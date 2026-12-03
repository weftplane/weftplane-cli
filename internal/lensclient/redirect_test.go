package lensclient

import (
	"net/http"
	"testing"
)

func TestNewPinsRedirectPolicyOnClone(t *testing.T) {
	hc := &http.Client{}
	_ = New("https://lens.example", "tok", hc)
	if hc.CheckRedirect != nil {
		t.Error("caller's client must not be mutated — the policy rides the clone")
	}
}
