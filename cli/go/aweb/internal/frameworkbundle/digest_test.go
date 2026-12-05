package frameworkbundle

import (
	"encoding/json"
	"os"
	"sort"
	"testing"
	"unicode/utf16"
)

const digestVectorPath = "../../../../../docs/vectors/framework-bundle-digest-v1.json"

type vectorFile struct {
	Path        string `json:"path"`
	ContentUTF8 string `json:"content_utf8"`
	Executable  bool   `json:"executable"`
}

type vectorControl struct {
	Name                  string       `json:"name"`
	Set                   []vectorFile `json:"set"`
	Remove                []string     `json:"remove"`
	Expected              string       `json:"expected"`
	ExpectedWhereBothName string       `json:"expected_where_both_names_exist"`
	Link                  *struct {
		Path   string `json:"path"`
		Target string `json:"target"`
	} `json:"link"`
	Directory string `json:"directory"`
	Fifo      string `json:"fifo"`
	Replace   string `json:"replace"`
	Modes     []struct {
		Path string `json:"path"`
		Add  string `json:"add"`
	} `json:"modes"`
	DigestOfTheBytes string `json:"digest_of_the_bytes"`
}

type digestVector struct {
	Tree         []vectorFile `json:"tree"`
	Expected     string       `json:"expected"`
	OrderWitness struct {
		ByteOrder              []string `json:"byte_order"`
		UTF16DefaultSortDigest string   `json:"utf16_default_sort_digest"`
	} `json:"order_witness"`
	Controls []vectorControl `json:"controls"`
}

func loadDigestVector(t *testing.T) digestVector {
	t.Helper()
	raw, err := os.ReadFile(digestVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	var vector digestVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Tree) == 0 || vector.Expected == "" || len(vector.Controls) == 0 {
		t.Fatalf("vector %s is missing its tree, expected digest or controls", digestVectorPath)
	}
	return vector
}

func (v digestVector) control(t *testing.T, name string) vectorControl {
	t.Helper()
	for _, control := range v.Controls {
		if control.Name == name {
			return control
		}
	}
	t.Fatalf("vector has no control %q", name)
	return vectorControl{}
}

func toFiles(tree []vectorFile) []File {
	files := make([]File, 0, len(tree))
	for _, entry := range tree {
		files = append(files, File{Path: entry.Path, Executable: entry.Executable, Content: []byte(entry.ContentUTF8)})
	}
	return files
}

// applyControl is the vector's tree with a control's removals and sets.
func applyControl(tree []vectorFile, control vectorControl) []vectorFile {
	removed := map[string]bool{}
	for _, path := range control.Remove {
		removed[path] = true
	}
	set := map[string]vectorFile{}
	for _, entry := range control.Set {
		set[entry.Path] = entry
	}
	var out []vectorFile
	for _, entry := range tree {
		if removed[entry.Path] {
			continue
		}
		if replacement, ok := set[entry.Path]; ok {
			out = append(out, replacement)
			delete(set, entry.Path)
			continue
		}
		out = append(out, entry)
	}
	for _, entry := range control.Set {
		if _, pending := set[entry.Path]; pending {
			out = append(out, entry)
		}
	}
	return out
}

func TestFrameMatchesTheVectorTree(t *testing.T) {
	vector := loadDigestVector(t)
	if got := frame(toFiles(vector.Tree)); got != vector.Expected {
		t.Fatalf("frame(tree) = %s, want %s", got, vector.Expected)
	}
}

func TestFrameOrdersByFullPathBytes(t *testing.T) {
	vector := loadDigestVector(t)
	files := toFiles(vector.Tree)
	sortFiles(files)
	var order []string
	for _, file := range files {
		order = append(order, file.Path)
	}
	if len(order) != len(vector.OrderWitness.ByteOrder) {
		t.Fatalf("order %q, want %q", order, vector.OrderWitness.ByteOrder)
	}
	for i := range order {
		if order[i] != vector.OrderWitness.ByteOrder[i] {
			t.Fatalf("order %q, want %q", order, vector.OrderWitness.ByteOrder)
		}
	}
}

// The witness is effective: framing the same files in UTF-16 code-unit order
// gives the vector's wrong digest, which differs from the expected one.
func TestTheUTF16OrderWitnessDiffers(t *testing.T) {
	vector := loadDigestVector(t)
	files := toFiles(vector.Tree)
	sort.SliceStable(files, func(i, j int) bool {
		a, b := utf16.Encode([]rune(files[i].Path)), utf16.Encode([]rune(files[j].Path))
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
	got := frameInOrder(files)
	if got != vector.OrderWitness.UTF16DefaultSortDigest {
		t.Fatalf("UTF-16 ordered frame = %s, want the vector's witness %s", got, vector.OrderWitness.UTF16DefaultSortDigest)
	}
	if got == vector.Expected {
		t.Fatal("the UTF-16 witness equals the expected digest, so it proves nothing")
	}
}

func TestFrameMatchesEachDigestControl(t *testing.T) {
	vector := loadDigestVector(t)
	checked := 0
	for _, control := range vector.Controls {
		want := control.Expected
		if control.ExpectedWhereBothName != "" {
			want = control.ExpectedWhereBothName
		}
		if len(want) < len("sha256-") || want[:len("sha256-")] != "sha256-" {
			continue
		}
		t.Run(control.Name, func(t *testing.T) {
			got := frame(toFiles(applyControl(vector.Tree, control)))
			if got != want {
				t.Fatalf("Frame = %s, want %s", got, want)
			}
			if got == vector.Expected {
				t.Fatal("the control does not change the digest")
			}
		})
		checked++
	}
	if checked != 6 {
		t.Fatalf("checked %d digest controls, the vector holds 6", checked)
	}
}
