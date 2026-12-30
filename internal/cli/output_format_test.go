package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cleanOutputEnv(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("WEFTPLANE_HOME", dir)
	t.Setenv("WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml"))
	t.Setenv("WEFTPLANE_OUTPUT", "")
	t.Setenv("WEFTPLANE_TOKEN", "")
	t.Setenv("NO_COLOR", "1")
}

func TestInvalidOutputFormatRejected(t *testing.T) {
	cases := []struct {
		cmd string
		arg string
	}{
		{"version", "xml"},
		{"version", "XML"},
		{"whoami", "xml"},
		{"whoami", "jsonx"},
	}
	for _, tc := range cases {
		t.Run(tc.cmd+"/"+tc.arg, func(t *testing.T) {
			cleanOutputEnv(t, t.TempDir())
			stdout, _, errText, code := captureRunErr(t, []string{"-o", tc.arg, tc.cmd})
			if code != 1 {
				t.Fatalf("exit = %d, want 1 (err %q)", code, errText)
			}
			if stdout != "" {
				t.Fatalf("invalid format fell back to output: %q", stdout)
			}
			want := `invalid output format "` + tc.arg + `" (expected table, json, or yaml)`
			if errText != want {
				t.Fatalf("error = %q, want %q", errText, want)
			}
		})
	}
}

func TestVersionOutputFormats(t *testing.T) {
	cases := []struct {
		format string
		want   string
	}{
		{"table", "wftctl dev"},
		{"json", `"contractVersion": "c10-v1"`},
		{"yaml", "contractversion: c10-v1"},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			cleanOutputEnv(t, t.TempDir())
			stdout, stderr, errText, code := captureRunErr(t, []string{"-o", tc.format, "version"})
			if code != 0 {
				t.Fatalf("exit = %d, err %q, stderr %q", code, errText, stderr)
			}
			if !strings.Contains(stdout, tc.want) {
				t.Fatalf("stdout missing %q:\n%s", tc.want, stdout)
			}
		})
	}
}

func TestWhoamiOutputFormats(t *testing.T) {
	core := stubCore(t, route{
		method: "GET", prefix: "/v1/whoami", status: 200,
		body: `{"principal":{"type":"user","id":"0191-usr"}}`,
	})
	cases := []struct {
		format string
		want   string
	}{
		{"table", "PRINCIPAL"},
		{"json", `"principal"`},
		{"yaml", "principal:"},
	}
	for _, tc := range cases {
		t.Run(tc.format, func(t *testing.T) {
			dir := t.TempDir()
			restore := goldenEnv(t, dir, core.URL)
			t.Cleanup(restore)
			t.Setenv("WEFTPLANE_OUTPUT", "")
			stdout, stderr, errText, code := captureRunErr(t, []string{"-o", tc.format, "whoami"})
			if code != 0 {
				t.Fatalf("exit = %d, err %q, stderr %q", code, errText, stderr)
			}
			if !strings.Contains(stdout, tc.want) {
				t.Fatalf("stdout missing %q:\n%s", tc.want, stdout)
			}
		})
	}
}

func TestOutputFormatPrecedenceValidated(t *testing.T) {
	cases := []struct {
		name         string
		configOutput string
		env          string
		flag         string
		wantCode     int
		wantOut      string
	}{
		{"invalid config default", "xml", "", "", 1, ""},
		{"env overrides invalid config", "xml", "yaml", "", 0, "contractversion: c10-v1"},
		{"invalid env", "json", "xml", "", 1, ""},
		{"flag overrides invalid env", "json", "xml", "table", 0, "wftctl dev"},
		{"invalid flag overrides valid env", "json", "yaml", "xml", 1, ""},
		{"valid config default", "json", "", "", 0, `"contractVersion": "c10-v1"`},
		{"default table", "", "", "", 0, "wftctl dev"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cleanOutputEnv(t, dir)
			t.Setenv("WEFTPLANE_OUTPUT", tc.env)
			cfg := "schemaVersion: 1\ndefaults:\n  output: " + tc.configOutput + "\n"
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{}
			if tc.flag != "" {
				args = append(args, "-o", tc.flag)
			}
			args = append(args, "version")
			stdout, _, errText, code := captureRunErr(t, args)
			if code != tc.wantCode {
				t.Fatalf("exit = %d, want %d (err %q, stdout %q)", code, tc.wantCode, errText, stdout)
			}
			if tc.wantCode != 0 {
				if stdout != "" {
					t.Fatalf("invalid format fell back to output: %q", stdout)
				}
				if !strings.Contains(errText, "invalid output format") {
					t.Fatalf("error = %q, want invalid output format", errText)
				}
				return
			}
			if !strings.Contains(stdout, tc.wantOut) {
				t.Fatalf("stdout missing %q:\n%s", tc.wantOut, stdout)
			}
		})
	}
}

func TestLocalCommandsValidateOutputFormat(t *testing.T) {
	file := writeRenderInput(t, renderTestCustom)
	base := []string{"render", "--file", file, "--puller-image", testPuller, "--runtime-image", testRuntimeImage}

	t.Run("invalid flag", func(t *testing.T) {
		cleanOutputEnv(t, t.TempDir())
		stdout, _, errText, code := captureRunErr(t, append([]string{"-o", "xml"}, base...))
		if code != 1 {
			t.Fatalf("exit = %d, want 1 (err %q)", code, errText)
		}
		if stdout != "" {
			t.Fatalf("invalid format fell back to output: %q", stdout)
		}
		want := `invalid output format "xml" (expected table, json, or yaml)`
		if errText != want {
			t.Fatalf("error = %q, want %q", errText, want)
		}
	})

	t.Run("invalid env", func(t *testing.T) {
		cleanOutputEnv(t, t.TempDir())
		t.Setenv("WEFTPLANE_OUTPUT", "xml")
		stdout, _, errText, code := captureRunErr(t, base)
		if code != 1 || stdout != "" || !strings.Contains(errText, "invalid output format") {
			t.Fatalf("exit = %d, stdout %q, err %q", code, stdout, errText)
		}
	})

	t.Run("flag overrides invalid env", func(t *testing.T) {
		cleanOutputEnv(t, t.TempDir())
		t.Setenv("WEFTPLANE_OUTPUT", "xml")
		stdout, stderr, errText, code := captureRunErr(t, append([]string{"-o", "json"}, base...))
		if code != 0 {
			t.Fatalf("exit = %d, err %q, stderr %q", code, errText, stderr)
		}
		var res map[string]any
		if err := json.Unmarshal([]byte(stdout), &res); err != nil {
			t.Fatalf("json output invalid: %v\n%s", err, stdout)
		}
		if res["digestSet"] == nil || res["digestSet"] == "" {
			t.Fatalf("json output missing digestSet: %v", res)
		}
	})

	t.Run("valid yaml", func(t *testing.T) {
		cleanOutputEnv(t, t.TempDir())
		stdout, stderr, errText, code := captureRunErr(t, append([]string{"-o", "yaml"}, base...))
		if code != 0 {
			t.Fatalf("exit = %d, err %q, stderr %q", code, errText, stderr)
		}
		if !strings.Contains(stdout, "digestSet:") {
			t.Fatalf("yaml output missing digestSet:\n%s", stdout)
		}
	})
}
