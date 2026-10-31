package main

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
)

type gzipAPIWriter struct {
	http.ResponseWriter
	gzip *gzip.Writer
}

func (w gzipAPIWriter) WriteHeader(code int) {
	w.Header().Del("Content-Length")
	w.ResponseWriter.WriteHeader(code)
}
func (w gzipAPIWriter) Write(b []byte) (int, error) {
	w.Header().Del("Content-Length")
	return w.gzip.Write(b)
}
func acceptsGzip(value string) bool {
	for _, part := range strings.Split(value, ",") {
		params := strings.Split(strings.TrimSpace(part), ";")
		if strings.TrimSpace(params[0]) != "gzip" {
			continue
		}
		quality := 1.0
		for _, p := range params[1:] {
			p = strings.TrimSpace(p)
			if strings.HasPrefix(p, "q=") {
				v, e := strconv.ParseFloat(strings.TrimPrefix(p, "q="), 64)
				if e != nil {
					return false
				}
				quality = v
			}
		}
		return quality > 0
	}
	return false
}
func compressAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || !strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/api/history/archives/") || (strings.HasPrefix(r.URL.Path, "/api/ssh/sessions/") && strings.HasSuffix(r.URL.Path, "/output")) {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		if !acceptsGzip(r.Header.Get("Accept-Encoding")) {
			next.ServeHTTP(w, r)
			return
		}
		zipped, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
		defer zipped.Close()
		w.Header().Set("Content-Encoding", "gzip")
		next.ServeHTTP(gzipAPIWriter{w, zipped}, r)
	})
}
