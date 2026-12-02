// Package httpguard защищает HTTP-интерфейсы модуля от межсайтовой подделки
// запросов (CSRF). Изменяющие запросы (все методы, кроме GET, HEAD и OPTIONS)
// отвергаются, если браузер сообщает, что они инициированы другим сайтом:
// заголовок Sec-Fetch-Site равен cross-site или same-site, либо заголовок
// Origin указывает на другой узел. Запросы без этих заголовков (GitLab,
// программные клиенты, curl) пропускаются: такие клиенты не исполняют чужие
// страницы и не несут учётных данных пользователя браузера.
package httpguard

import (
	"net/http"
	"net/url"
	"strings"
)

// SameOrigin оборачивает обработчик проверкой происхождения запроса.
func SameOrigin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !Allowed(r) {
			http.Error(w, "межсайтовый запрос отклонён", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Allowed сообщает, можно ли обработать запрос.
func Allowed(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
	case "cross-site", "same-site":
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if origin == "null" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}
