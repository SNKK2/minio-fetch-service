// minio-fetch-service
//
// 一个很小的转存服务：POST 一个临时下载链接，服务把它下载下来、
// 存进 Sealos 对象存储（MinIO / S3 兼容），返回一个永久公开链接。
//
// 接口：
//   GET  /health          健康检查
//   POST /fetch           Authorization: Bearer <API_TOKEN>
//     请求  {"url": "https://example.com/temp/file.pdf", "filename": "可选名字.pdf"}
//     返回  {"url": "https://objectstorageapi.hzh.sealos.run/<bucket>/uploads/...",
//            "key": "uploads/...", "size": 12345, "content_type": "application/pdf"}
//
// 永久链接的前提：Sealos 控制台里把 bucket 设为 publicRead（任何人可读、
// 写仍需密钥），这样返回的 URL 不用签名、不会过期。bucket 保持 private 的话，
// 链接打不开——不要用 presigned URL 冒充永久链接，它会过期。
//
// 配置（环境变量，见 .env.example）：
//   S3_ENDPOINT      对象存储 endpoint，如 objectstorageapi.hzh.sealos.run（外网）
//                    或 object-storage.objectstorage-system.svc.cluster.local（部署在 Sealos 内时用内网）
//   S3_ACCESS_KEY / S3_SECRET_KEY / S3_BUCKET / S3_REGION（默认 us-east-1）
//   PUBLIC_BASE_URL  返回给用户的永久链接前缀，如 https://objectstorageapi.hzh.sealos.run/<bucket>
//                    不填则按 S3_ENDPOINT + S3_BUCKET 自动拼
//   API_TOKEN        调用 /fetch 必须带的 Bearer token；不填则不校验（仅本地测试时）
//   MAX_MB           单文件上限（MB），默认 200
//   PORT             监听端口，默认 8080
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type config struct {
	endpoint      string
	accessKey     string
	secretKey     string
	bucket        string
	region        string
	useSSL        bool
	publicBaseURL string
	apiToken      string
	maxBytes      int64
	port          string
}

func loadConfig() config {
	maxMB, _ := strconv.ParseInt(envOr("MAX_MB", "200"), 10, 64)
	if maxMB <= 0 {
		maxMB = 200
	}
	useSSL := envOr("S3_USE_SSL", "true") != "false"
	return config{
		endpoint:      mustEnv("S3_ENDPOINT"),
		accessKey:     mustEnv("S3_ACCESS_KEY"),
		secretKey:     mustEnv("S3_SECRET_KEY"),
		bucket:        mustEnv("S3_BUCKET"),
		region:        envOr("S3_REGION", "us-east-1"),
		useSSL:        useSSL,
		publicBaseURL: strings.TrimRight(envOr("PUBLIC_BASE_URL", ""), "/"),
		apiToken:      os.Getenv("API_TOKEN"),
		maxBytes:      maxMB * 1024 * 1024,
		port:          envOr("PORT", "8080"),
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func mustEnv(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("缺少必要的环境变量 %s（见 .env.example）", k)
	}
	return v
}

// ---------- SSRF 防护：只允许访问公网 http/https ----------

// isPublicIP：拒绝内网、回环、链路本地、未指定、组播等地址。
func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return false
	}
	// Go 1.17+ 的 IsPrivate 不含 100.64.0.0/10（CGNAT），单独拦掉。
	if ip4 := ip.To4(); ip4 != nil {
		if ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
			return false
		}
	}
	return true
}

// validatePublicURL：校验 URL 格式，并解析主机名、确保全部解析到的 IP 都是公网 IP。
func validatePublicURL(raw string) (*url.URL, error) {
	if len(raw) > 2048 {
		return nil, fmt.Errorf("url 太长")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("url 解析失败：%w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("只支持 http/https")
	}
	if u.User != nil {
		return nil, fmt.Errorf("url 不能带用户名密码")
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("url 缺少主机名")
	}
	if ip := net.ParseIP(host); ip != nil {
		if !isPublicIP(ip) {
			return nil, fmt.Errorf("不允许访问内网地址 %s", host)
		}
		return u, nil
	}
	ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip", host)
	if err != nil {
		return nil, fmt.Errorf("域名解析失败：%w", err)
	}
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return nil, fmt.Errorf("域名 %s 解析到了内网地址", host)
		}
	}
	return u, nil
}

// guardedClient：拨号时再次校验解析到的 IP（防 DNS 重绑定），
// 并对每次跳转重新校验目标 URL。
func guardedClient() *http.Client {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil {
				if !isPublicIP(ip) {
					return nil, fmt.Errorf("不允许连接内网地址 %s", host)
				}
			} else {
				ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
				if err != nil {
					return nil, err
				}
				for _, ip := range ips {
					if !isPublicIP(ip) {
						return nil, fmt.Errorf("域名 %s 解析到了内网地址", host)
					}
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("跳转次数过多")
			}
			if _, err := validatePublicURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}
}

// ---------- 文件名处理 ----------

func sanitizeFilename(name string) string {
	name = path.Base(name)
	name = strings.Trim(name, " .")
	if name == "" || name == "." || name == "/" {
		name = "file"
	}
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '.' || r == '-' || r == '_' || r >= 0x4e00 && r <= 0x9fff:
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if len(out) > 100 {
		ext := filepath.Ext(out)
		out = out[:100-len(ext)] + ext
	}
	if out == "" {
		out = "file"
	}
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// guessFilename：优先用请求里给的 filename，其次 Content-Disposition，
// 再其次 URL 路径里的名字，最后按 Content-Type 猜一个扩展名。
func guessFilename(want, rawurl, disposition, contentType string) string {
	if want != "" {
		return sanitizeFilename(want)
	}
	if disposition != "" {
		if _, params, err := mime.ParseMediaType(disposition); err == nil {
			if fn := params["filename*"]; fn != "" {
				return sanitizeFilename(fn)
			}
			if fn := params["filename"]; fn != "" {
				return sanitizeFilename(fn)
			}
		}
	}
	if u, err := url.Parse(rawurl); err == nil {
		if base := path.Base(u.Path); base != "" && base != "/" && base != "." {
			return sanitizeFilename(base)
		}
	}
	ext := ""
	if contentType != "" {
		if exts, _ := mime.ExtensionsByType(strings.Split(contentType, ";")[0]); len(exts) > 0 {
			ext = exts[0]
		}
	}
	return "file" + ext
}

// ---------- 服务 ----------

type fetchRequest struct {
	URL      string `json:"url"`
	Filename string `json:"filename"`
}

type fetchResponse struct {
	URL         string `json:"url"`
	Key         string `json:"key"`
	Size        int64  `json:"size"`
	ContentType string `json:"content_type"`
}

type server struct {
	cfg    config
	mc     *minio.Client
	client *http.Client
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *server) authOK(r *http.Request) bool {
	if s.cfg.apiToken == "" {
		return true // 本地测试模式；部署时务必设置 API_TOKEN
	}
	h := r.Header.Get("Authorization")
	return h == "Bearer "+s.cfg.apiToken
}

func (s *server) handleFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "只支持 POST")
		return
	}
	if !s.authOK(r) {
		writeErr(w, http.StatusUnauthorized, "未授权：请带 Authorization: Bearer <API_TOKEN>")
		return
	}
	var req fetchRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体必须是 JSON：{\"url\": \"...\"}")
		return
	}
	u, err := validatePublicURL(strings.TrimSpace(req.URL))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// 下载到临时文件（不限内存占用，顺便拿到准确大小）。
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	download, err := s.download(ctx, u)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "下载失败："+err.Error())
		return
	}
	defer download.cleanup()

	filename := guessFilename(req.Filename, u.String(), download.disposition, download.contentType)
	ext := filepath.Ext(filename)
	key := fmt.Sprintf("uploads/%s/%d-%s%s",
		time.Now().Format("2006-01-02"), time.Now().Unix(), randHex(6), ext)

	// 上传到 MinIO。
	f, err := os.Open(download.path)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取临时文件失败："+err.Error())
		return
	}
	defer f.Close()
	ct := download.contentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	_, err = s.mc.PutObject(ctx, s.cfg.bucket, key, f, download.size,
		minio.PutObjectOptions{ContentType: ct})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "上传到对象存储失败："+err.Error())
		return
	}

	publicBase := s.cfg.publicBaseURL
	if publicBase == "" {
		scheme := "https"
		if !s.cfg.useSSL {
			scheme = "http"
		}
		publicBase = fmt.Sprintf("%s://%s/%s", scheme, s.cfg.endpoint, s.cfg.bucket)
	}
	writeJSON(w, http.StatusOK, fetchResponse{
		URL:         publicBase + "/" + key,
		Key:         key,
		Size:        download.size,
		ContentType: ct,
	})
	log.Printf("已转存 %s -> %s (%d 字节)", u.String(), key, download.size)
}

type downloadResult struct {
	path         string
	size         int64
	contentType  string
	disposition  string
}

func (d *downloadResult) cleanup() { _ = os.Remove(d.path) }

func (s *server) download(ctx context.Context, u *url.URL) (*downloadResult, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("User-Agent", "minio-fetch-service/1.0")
	resp, err := s.client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("对方返回 HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > s.cfg.maxBytes {
		return nil, fmt.Errorf("文件太大（%d 字节，上限 %d 字节）", resp.ContentLength, s.cfg.maxBytes)
	}
	tmp, err := os.CreateTemp("", "minio-fetch-*")
	if err != nil {
		return nil, err
	}
	// 多读 1 字节，用来发现超过上限的情况。
	written, err := io.Copy(tmp, io.LimitReader(resp.Body, s.cfg.maxBytes+1))
	_ = tmp.Close()
	if err != nil {
		_ = os.Remove(tmp.Name())
		return nil, err
	}
	if written > s.cfg.maxBytes {
		_ = os.Remove(tmp.Name())
		return nil, fmt.Errorf("文件太大（超过 %d 字节上限）", s.cfg.maxBytes)
	}
	return &downloadResult{
		path:        tmp.Name(),
		size:        written,
		contentType: resp.Header.Get("Content-Type"),
		disposition: resp.Header.Get("Content-Disposition"),
	}, nil
}

func main() {
	cfg := loadConfig()
	mc, err := minio.New(cfg.endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.accessKey, cfg.secretKey, ""),
		Secure: cfg.useSSL,
		Region: cfg.region,
	})
	if err != nil {
		log.Fatalf("初始化对象存储客户端失败：%v", err)
	}
	// 启动时确认 bucket 存在，配错了立刻报错而不是等第一次调用才发现。
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	exists, err := mc.BucketExists(ctx, cfg.bucket)
	if err != nil {
		log.Fatalf("检查 bucket %q 失败：%v（endpoint / 密钥可能配错了）", cfg.bucket, err)
	}
	if !exists {
		log.Fatalf("bucket %q 不存在，请先在 Sealos 控制台创建它", cfg.bucket)
	}
	if cfg.apiToken == "" {
		log.Printf("警告：未设置 API_TOKEN，/fetch 接口无鉴权，仅供本地测试")
	}
	s := &server{cfg: cfg, mc: mc, client: guardedClient()}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/fetch", s.handleFetch)
	log.Printf("minio-fetch-service 启动，监听 :%s，bucket=%s", cfg.port, cfg.bucket)
	if err := http.ListenAndServe(":"+cfg.port, mux); err != nil {
		log.Fatalf("服务退出：%v", err)
	}
}
