# ---- build stage ----
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/tip-server ./cmd/server

# ---- runtime stage ----
FROM alpine:3.20
RUN adduser -D -H tip && apk add --no-cache ca-certificates tzdata
COPY --from=build /out/tip-server /usr/local/bin/tip-server
USER tip
EXPOSE 8080
ENTRYPOINT ["tip-server"]
