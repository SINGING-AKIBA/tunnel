package util

import (
	"errors"
	"strings"
	"testing"
)

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("随机源不可用") }

func TestSecureRandomToken(t *testing.T) {
	got, err := secureRandomToken(strings.NewReader("abcd"), 2)
	if err != nil {
		t.Fatalf("生成令牌失败: %v", err)
	}
	if got != "6162" {
		t.Fatalf("令牌内容不正确: %q", got)
	}
	if _, err := secureRandomToken(failingReader{}, 8); err == nil {
		t.Fatal("随机源失败时必须返回错误")
	}
}
