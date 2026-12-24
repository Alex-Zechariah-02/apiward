// Fixture bounds: control authentication, receipt recording and capped
// recorded fields.

package testfixture

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestControlEmptySecret(t *testing.T) {
	control := service(t, "orders").Control(nil)
	for _, header := range []string{"", "Bearer ", "Bearer x"} {
		req := httptest.NewRequest(http.MethodPost, ResetPath, nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		rec := httptest.NewRecorder()
		control.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("empty secret, Authorization %q: %d", header, rec.Code)
		}
	}
}

func TestReceiptFieldsCapped(t *testing.T) {
	s := service(t, "orders")
	long := strings.Repeat("x", maxRecordedTarget+100)
	req := httptest.NewRequest(http.MethodGet, "/orders", nil)
	for _, name := range []string{"X-Request-Id", "X-Gateway-Generation", "X-Gateway-Subject", "X-Gateway-Roles"} {
		req.Header.Set(name, long)
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("receipt request: status %d", rec.Code)
	}
	r := s.receipts[0]
	for name, value := range map[string]string{"request ID": r.RequestID, "generation": r.Generation, "subject": r.Subject, "roles": r.Roles} {
		if len(value) != maxRecordedTarget {
			t.Errorf("%s kept %d bytes, want %d", name, len(value), maxRecordedTarget)
		}
	}
}

func TestEveryArrivalIsRecorded(t *testing.T) {
	s := service(t, "orders")
	requests := []struct {
		request *http.Request
		status  int
	}{
		{httptest.NewRequest(http.MethodGet, "/unknown", nil), http.StatusNotFound},
		{httptest.NewRequest(http.MethodDelete, "/orders", nil), http.StatusNotFound},
		{httptest.NewRequest(http.MethodGet, "/orders/ORD-1001/extra", nil), http.StatusNotFound},
		{httptest.NewRequest(http.MethodPost, "/orders", strings.NewReader(strings.Repeat("x", maxBodyBytes+1))), http.StatusRequestEntityTooLarge},
	}
	for _, tc := range requests {
		tc.request.Header.Set("Authorization", "Bearer must-not-be-recorded")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, tc.request)
		if rec.Code != tc.status {
			t.Errorf("request %s %s: status %d, want %d", tc.request.Method, tc.request.URL.Path, rec.Code, tc.status)
		}
	}
	if len(s.receipts) != len(requests) {
		t.Fatalf("%d receipts for %d requests", len(s.receipts), len(requests))
	}
	for i, r := range s.receipts[:3] {
		if r.Operation != "" || r.Status != http.StatusNotFound {
			t.Errorf("receipt %d: %+v, want an unmatched 404", i, r)
		}
	}
	if s.receipts[3].Status != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: %+v", s.receipts[3])
	}
	recorded, err := json.Marshal(s.receipts)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(recorded, []byte("must-not-be-recorded")) || !s.receipts[0].Authorization {
		t.Errorf("receipts must note only the presence of a credential: %s", recorded)
	}
}

func TestFullReceiptLogRefusesRequests(t *testing.T) {
	s := service(t, "inventory")
	for range maxReceipts {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/inventory/items", nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("fill request: status %d", rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPatch, "/inventory/items/ITM-001", strings.NewReader(`{"delta":1}`)))
	if rec.Code != http.StatusServiceUnavailable || len(s.receipts) != maxReceipts {
		t.Fatalf("status %d with %d receipts", rec.Code, len(s.receipts))
	}
	data, ok := s.data.(*inventory)
	if !ok {
		t.Fatalf("inventory data is %T", s.data)
	}
	if data.items[0].Stock != 40 {
		t.Fatal("state changed although the request was refused")
	}
}
