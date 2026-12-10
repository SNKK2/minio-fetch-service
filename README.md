# minio-fetch-service：临时链接 → MinIO 永久链接

发一个临时下载链接给它，它下载下来存进 Sealos 对象存储，返回一个永久公开链接。

```bash
curl -X POST http://localhost:8080/fetch \
  -H "Authorization: Bearer <你的API_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com/temp/file.pdf"}'

# {"url":"https://objectstorageapi.hzh.sealos.run/<bucket>/uploads/2026-12-10/1733...-a1b2c3d4e5f6.pdf",
#  "key":"uploads/2026-12-10/1733...-a1b2c3d4e5f6.pdf","size":123456,"content_type":"application/pdf"}
```

## 先搞懂：Sealos 的 MinIO 怎么控制

Sealos 的对象存储就是托管的 MinIO，S3 兼容。不用你自己搭 MinIO，有三种控制方式：

1. **控制台**（https://hzh.sealos.run → 对象存储）：建 bucket、改权限、传文件、看 4 个关键值。
   建 bucket 时权限选 `publicRead`——任何人可读、写仍需密钥，这样返回的链接才是永久有效的。
   每个 bucket 有 4 个值：Access Key、Secret Key、Internal endpoint、External endpoint。
   - 杭州区外网 endpoint：`objectstorageapi.hzh.sealos.run`
   - 内网 endpoint（服务跑在 Sealos 里面时用）：`object-storage.objectstorage-system.svc.cluster.local`
2. **S3 API / SDK**：任何 MinIO / AWS S3 的 SDK、CLI 都能用，服务就是这么干的。
   比如命令行：`mc alias set sealos https://objectstorageapi.hzh.sealos.run <AccessKey> <SecretKey>`，
   然后 `mc ls sealos/<bucket>`、`mc cp` 都行。也有 `sealos-cli s3`。
3. **这个服务**：把“下载 + 上传 + 拼永久链接”包成一个接口。

永久链接的格式就是 `https://<外网endpoint>/<bucket>/<key>`，bucket 是 publicRead 就一直能打开。
不要用 presigned URL 冒充永久链接——它带签名有效期，过期就打不开。

## 本地跑

```bash
cp .env.example .env   # 填上你的 Access Key、Secret Key、bucket 名
go run .               # 或 go build -o fetch-service . && ./fetch-service
```

服务启动时会检查 bucket 是否存在，配错 endpoint/密钥/bucket 名会立刻报错。

## 部署到 Sealos（推荐）

1. 把代码推到 GitHub（不要提交 `.env`）。
2. Sealos 控制台 → 应用管理（Launchpad）→ 新建应用 → 选这个仓库，Sealos 会用 Dockerfile 构建。
3. 环境变量里填 `.env.example` 里的值。注意两点：
   - `S3_ENDPOINT` 填**内网** endpoint（`object-storage.objectstorage-system.svc.cluster.local`），走内网更快、不收外网流量费；
   - `PUBLIC_BASE_URL` 必须显式填**外网**地址（`https://objectstorageapi.hzh.sealos.run/<bucket>`），不然返回的链接是内网地址，外网打不开。
4. 端口填 8080，打开外网访问，拿到域名后就能调了。

## 接口

### `POST /fetch`

Header：`Authorization: Bearer <API_TOKEN>`

Body：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `url` | 是 | 要下载的临时链接，只接受 http/https |
| `filename` | 否 | 想指定的文件名；不填则按对方的 Content-Disposition 或链接里的名字来 |

返回：`{"url", "key", "size", "content_type"}`。`url` 就是永久链接。

### `GET /health`

返回 `{"status":"ok"}`，给 Sealos 做健康检查用。

## 安全上注意的三件事

- **鉴权**：`API_TOKEN` 一定要设一个长随机串，不然任何人都能拿你的服务当免费下载站、往你的 bucket 里塞东西。
- **防 SSRF**：服务只下载公网 http/https 链接，内网地址（10.x、192.168.x、169.254.x、localhost 等）会被拦掉，连跳转到的内网地址也会拦。下载 10 分钟超时、单文件默认上限 200MB（`MAX_MB` 可调）。
- **bucket 权限**：只开 `publicRead`，别开 `publicReadWrite`，不然任何人都能往里写。
