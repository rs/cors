package gin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.ReleaseMode)
}

func TestAllowAllNotNil(t *testing.T) {
	handler := AllowAll()
	if handler == nil {
		t.Error("Should not return nil Gin handler")
	}
}

func TestDefaultNotNil(t *testing.T) {
	handler := Default()
	if handler == nil {
		t.Error("Should not return nil Gin handler")
	}
}

func TestNewNotNil(t *testing.T) {
	handler := New(Options{})
	if handler == nil {
		t.Error("Should not return nil Gin handler")
	}
}

func TestCorsWrapper_buildAbortsWhenPreflight(t *testing.T) {
	res := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(res)
	ctx.Request, _ = http.NewRequest("OPTIONS", "http://example.com/foo", nil)
	ctx.Request.Header.Add("Origin", "http://example.org")
	ctx.Request.Header.Add("Access-Control-Request-Method", "POST")
	ctx.Status(http.StatusAccepted)
	res.Code = http.StatusAccepted

	handler := New(Options{ /* Intentionally left blank. */ })

	handler(ctx)

	if !ctx.IsAborted() {
		t.Error("Should abort on preflight requests")
	}
	if res.Code != http.StatusNoContent {
		t.Error("Should abort with 204 Non Content status")
	}
}

func TestCorsWrapper_buildNotAbortsWhenPassthrough(t *testing.T) {
	res := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(res)
	ctx.Request, _ = http.NewRequest("OPTIONS", "http://example.com/foo", nil)
	ctx.Request.Header.Add("Origin", "http://example.org")
	ctx.Request.Header.Add("Access-Control-Request-Method", "POST")

	handler := New(Options{
		OptionsPassthrough: true,
	})

	handler(ctx)

	if ctx.IsAborted() {
		t.Error("Should not abort when OPTIONS passthrough enabled")
	}
}

func TestCorsWrapper_buildOriginlessOptionsReachesRoute(t *testing.T) {
	router := gin.New()
	router.Use(New(Options{}))
	reached := false
	router.OPTIONS("/foo", func(ctx *gin.Context) {
		reached = true
		ctx.Status(http.StatusTeapot)
	})

	req, _ := http.NewRequest("OPTIONS", "http://example.com/foo", nil)
	req.Header.Add("Access-Control-Request-Method", "POST")
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)

	if !reached {
		t.Error("Origin-less OPTIONS should reach the route handler")
	}
	if res.Code != http.StatusTeapot {
		t.Errorf("Should keep route status, got %d", res.Code)
	}
}

func TestCorsWrapper_buildPreflightKeepsConfiguredStatus(t *testing.T) {
	router := gin.New()
	router.Use(New(Options{OptionsSuccessStatus: http.StatusOK}))
	router.OPTIONS("/foo", func(ctx *gin.Context) {
		ctx.Status(http.StatusTeapot)
	})

	req, _ := http.NewRequest("OPTIONS", "http://example.com/foo", nil)
	req.Header.Add("Origin", "http://example.org")
	req.Header.Add("Access-Control-Request-Method", "POST")
	res := httptest.NewRecorder()
	router.ServeHTTP(res, req)

	if res.Code != http.StatusOK {
		t.Errorf("Genuine preflight should keep configured success status, got %d", res.Code)
	}
}
