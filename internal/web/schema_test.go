package web

import (
	"bytes"
	"mime/multipart"
	"testing"
)

func TestKeyRequestAndFormSchema(t *testing.T) {
	h := New(DefaultConfig(), nil)
	if w := request(h, "/api/keys", []byte("x"), "text/plain"); w.Code != 400 || w.Header().Get("Content-Disposition") != "" {
		t.Fatal("nonempty generation body accepted")
	}
	for _, route := range []string{"/api/encrypt", "/api/decrypt"} {
		for _, fields := range [][]string{{"file"}, {"key"}, {"file", "key", "extra"}, {"file", "key", "file"}, {"file", "key", "key"}} {
			var b bytes.Buffer
			mw := multipart.NewWriter(&b)
			for _, n := range fields {
				part, err := mw.CreateFormFile(n, "test.bin")
				if err != nil {
					t.Fatal(err)
				}
				part.Write([]byte("sample"))
			}
			mw.Close()
			w := request(h, route, b.Bytes(), mw.FormDataContentType())
			if w.Code != 400 || w.Header().Get("Content-Disposition") != "" || !bytes.Contains(w.Body.Bytes(), []byte("два файлові поля")) {
				t.Fatalf("%s %v: schema refusal missing", route, fields)
			}
		}
	}
}
