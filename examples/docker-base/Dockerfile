# Old Alpine base on purpose: a Rollguard demo target.
FROM alpine:3.14.0
RUN apk add --no-cache busybox-extras \
    && mkdir -p /www && echo ok > /www/health
EXPOSE 8080
USER nobody
CMD ["busybox-extras", "httpd", "-f", "-v", "-p", "8080", "-h", "/www"]
