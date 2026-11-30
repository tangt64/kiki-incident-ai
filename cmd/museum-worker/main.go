package main

import (
	"context"
	"flag"
	"kiki-incident-ai/internal/museumworker"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	socket := flag.String("socket", "", "전용 Unix 소켓 경로")
	root := flag.String("root", "", "Museum 작업 전용 디렉터리")
	image := flag.String("image", "", "허용한 이미지 digest")
	network := flag.String("network", "none", "none 또는 slirp4netns")
	tokenFile := flag.String("token-file", "", "루프백 연결 전용 인증 파일")
	flag.Parse()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if *socket == "" {
		log.Fatal("소켓 경로가 필요합니다")
	}
	token := ""
	if *tokenFile != "" {
		b, e := os.ReadFile(*tokenFile)
		if e != nil {
			log.Fatal("워커 인증 파일을 읽을 수 없습니다")
		}
		token = strings.TrimSpace(string(b))
	}
	if e := museumworker.Serve(ctx, *socket, museumworker.Config{Root: *root, Image: *image, Network: *network, Token: token}); e != nil {
		log.Fatal(e)
	}
}
