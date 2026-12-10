# 构建阶段
FROM golang:1.24-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/minio-fetch-service .

# 运行阶段：只留二进制 + CA 证书（下载 https 链接要验签）
FROM alpine:3.21
RUN apk add --no-cache ca-certificates
COPY --from=build /out/minio-fetch-service /usr/local/bin/minio-fetch-service
ENV PORT=8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/minio-fetch-service"]
