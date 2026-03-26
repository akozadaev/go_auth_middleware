package middleware

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	headerXTimestamp = "X-Timestamp"
	headerXSignature = "X-Signature"
	maxClockSkewSec  = int64(60)
)

func HMACSignature(secret string) func(http.Handler) http.Handler {
	return HMACSignatureWithNow(secret, time.Now)
}

func BearerTocken(secret string) func(http.Handler) http.Handler {
	return BearerToken(secret)
}

func HMACSignatureWithNow(secret string, nowFn func() time.Time) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			timestampRaw := strings.TrimSpace(request.Header.Get(headerXTimestamp))
			signatureRaw := strings.TrimSpace(request.Header.Get(headerXSignature))
			if timestampRaw == "" || signatureRaw == "" {
				http.Error(responseWriter, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			timestamp, err := strconv.ParseInt(timestampRaw, 10, 64)
			if err != nil {
				http.Error(responseWriter, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			nowUnix := nowFn().Unix()
			diff := nowUnix - timestamp
			if diff < 0 {
				diff = -diff
			}
			if diff > maxClockSkewSec {
				http.Error(responseWriter, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			expected := computeTimestampHMAC(timestampRaw, secret)
			if subtle.ConstantTimeCompare([]byte(signatureRaw), []byte(expected)) != 1 {
				http.Error(responseWriter, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			next.ServeHTTP(responseWriter, request)
		})
	}
}

func BearerToken(secret string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			authHeader := strings.TrimSpace(request.Header.Get("Authorization"))
			if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer ") {
				http.Error(responseWriter, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			token := strings.TrimPrefix(authHeader, "Bearer ")
			if subtle.ConstantTimeCompare([]byte(token), []byte(secret)) != 1 {
				http.Error(responseWriter, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			next.ServeHTTP(responseWriter, request)
		})
	}
}

func computeTimestampHMAC(timestamp, secret string) string {
	digest := hmac.New(sha256.New, []byte(secret))
	_, _ = digest.Write([]byte(timestamp))

	return hex.EncodeToString(digest.Sum(nil))
}
