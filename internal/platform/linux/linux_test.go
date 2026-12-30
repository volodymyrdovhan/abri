package linux

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/volodymyrdovhan/abri/internal/platform"
)

func TestAnchors(t *testing.T) {
	p := New("/", "/home/alex")
	for anchor, want := range map[platform.Anchor]string{
		platform.AnchorSystemConfig:       "/etc",
		platform.AnchorUserState:          "/home/alex/.abri",
		platform.AnchorHome:               "/home/alex",
		platform.AnchorProgramFiles:       "",
		platform.AnchorManagedPreferences: "",
	} {
		if got, ok := p.Anchor(anchor); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", anchor, got, ok, want)
		}
	}
}

func TestRelease(t *testing.T) {
	for _, tc := range []struct{ file, want string }{
		{"NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n", "ubuntu 24.04"},
		{"ID=arch\n", "arch"},
		{"ID=debian\nVERSION_ID=\"\x1b[31m\"\n", "debian"},
		{"ID=\"\x1b]0;title\"\nVERSION_ID=1\n", "unknown"},
		{"", "unknown"},
	} {
		if got := release([]byte(tc.file)); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.file, got, tc.want)
		}
	}
}

// lay writes the named files under a new root; a value starting with "->" is a link to what follows.
func lay(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, content := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		var err error
		if target, ok := strings.CutPrefix(content, "->"); ok {
			err = os.Symlink(target, path)
		} else {
			err = os.WriteFile(path, []byte(content), 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestInfoReadsOSRelease(t *testing.T) {
	const local, vendor = "etc/os-release", "usr/lib/os-release"
	const own, shipped = "ID=debian\nVERSION_ID=13\n", "ID=fedora\nVERSION_ID=43\n"
	for _, tc := range []struct {
		name, want string
		files      map[string]string
	}{
		{"the local file comes first", "debian 13", map[string]string{local: own, vendor: shipped}},
		{"the usual link", "fedora 43", map[string]string{local: "->../usr/lib/os-release", vendor: shipped}},
		{"the usual link, absolute", "fedora 43", map[string]string{local: "->/usr/lib/os-release", vendor: shipped}},
		{"no local file", "fedora 43", map[string]string{vendor: shipped}},
		{"neither file", "unknown", nil},
		{"a link out of the two files", "unknown", map[string]string{local: "->../srv/release", "srv/release": own, vendor: shipped}},
		{"a loop of links", "unknown", map[string]string{local: "->os-release", vendor: shipped}},
		{"not a file", "unknown", map[string]string{local + "/inside": own, vendor: shipped}},
		{"a link through a folder that is missing", "unknown", map[string]string{local: "->../missing/../usr/lib/os-release", vendor: shipped}},
		{"the local folder is a file", "unknown", map[string]string{"etc": "x", vendor: shipped}},
		{"the local folder is a link", "unknown", map[string]string{"etc": "->srv/conf", "srv/conf/os-release": "->../usr/lib/os-release", vendor: shipped}},
		{"denied", "unknown", map[string]string{local: own, vendor: shipped}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := lay(t, tc.files)
			if tc.name == "denied" {
				if os.Getuid() == 0 {
					t.Skip("root reads a file of mode 0")
				}
				if err := os.Chmod(filepath.Join(root, local), 0); err != nil {
					t.Fatal(err)
				}
			}
			info, err := New(root, filepath.Join(root, "home")).Info(context.Background())
			if err != nil || info.OS != "linux" || info.Version != tc.want {
				t.Fatalf("%+v, %v; want %q", info, err, tc.want)
			}
		})
	}
}

// Root may run without the capabilities that pass over permission bits, so the bits decide.
func TestRootGetsWhatTheBitsGive(t *testing.T) {
	root := lay(t, map[string]string{"denied": "x", "owned": "x"})
	p := New(root, root)
	p.uid = 0
	for name, tc := range map[string]struct {
		mode os.FileMode
		read bool
	}{
		"denied": {0, false},
		// The file belongs to the user running the test: root reads it as its owner only if that is root.
		"owned": {0o400, os.Getuid() == 0},
	} {
		path := filepath.Join(root, name)
		if err := os.Chmod(path, tc.mode); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if read, search := p.UserAccess(info); read != tc.read || search {
			t.Errorf("%s: read %v search %v, want %v false", name, read, search, tc.read)
		}
	}
}
