FROM golang:1.23-alpine AS builder

RUN apk add --no-cache git ca-certificates tzdata

WORKDIR /app
COPY . .

WORKDIR /app/examples
RUN go mod download
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" \
    -o /enterprise-toolkit .

FROM scratch

COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /enterprise-toolkit /enterprise-toolkit

ENV TZ=Asia/Bangkok

EXPOSE 8080

ENTRYPOINT ["/enterprise-toolkit"]
