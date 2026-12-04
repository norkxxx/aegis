package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var gitObject = regexp.MustCompile("^(?:[0-9a-f]{40}|[0-9a-f]{64})$")

// Pin reads to the listed commits. The device and owner blob IDs are used
// as cache revisions so a revocation invalidates the displayed row.
func adminIndex(t tokens) ([]byte, error) {
	var lines []string
	for page := 1; ; page++ {
		var refs []struct {
			Name   string
			Commit struct{ SHA string }
		}
		if err := api(t.Requests, intake, "GET", fmt.Sprintf("/branches?per_page=100&page=%d", page), nil, &refs); err != nil {
			if page == 1 && err == statusError(409) {
				break
			}
			return nil, err
		}
		for _, ref := range refs {
			if validBranch.MatchString(ref.Name) {
				if !gitObject.MatchString(ref.Commit.SHA) {
					return nil, invalid
				}
				lines = append(lines, ref.Name+" "+ref.Commit.SHA)
			}
		}
		if len(refs) < 100 {
			break
		}
	}
	var head struct{ Object struct{ SHA string } }
	err := api(t.Certificates, issued, "GET", "/git/ref/heads/main", nil, &head)
	if err != nil && err != statusError(409) {
		return nil, err
	}
	if err == nil {
		snap := head.Object.SHA
		if !gitObject.MatchString(snap) {
			return nil, invalid
		}
		var commit struct{ Tree struct{ SHA string } }
		if err = api(t.Certificates, issued, "GET", "/git/commits/"+snap, nil, &commit); err != nil {
			return nil, err
		}
		if !gitObject.MatchString(commit.Tree.SHA) {
			return nil, invalid
		}
		var tree struct {
			Truncated bool
			Tree      []struct{ Path, Type, SHA string }
		}
		if err = api(t.Certificates, issued, "GET", "/git/trees/"+commit.Tree.SHA+"?recursive=1", nil, &tree); err != nil {
			return nil, err
		}
		if tree.Truncated {
			return nil, errors.New("GitHub вернул неполный реестр устройств")
		}
		devices, owners, history := map[string]string{}, map[string]string{}, map[string]string{}
		for _, f := range tree.Tree {
			if f.Type != "blob" {
				continue
			}
			dir, name, ok := strings.Cut(f.Path, "/")
			if !ok {
				continue
			}
			var id string
			switch dir {
			case "devices":
				id, ok = strings.CutSuffix(name, ".asc")
			case "enrollments":
				id, ok = strings.CutSuffix(name, ".json")
			case "owners":
				id, ok = strings.CutSuffix(name, ".txt")
			default:
				continue
			}
			if !ok || !validID.MatchString(id) {
				continue
			}
			if !gitObject.MatchString(f.SHA) {
				return nil, invalid
			}
			if dir == "enrollments" {
				history[id] = f.SHA
			} else if dir == "owners" {
				owners[id] = f.SHA
			} else {
				devices[id] = f.SHA
			}
		}
		for id, blob := range devices {
			owner, record := owners[id], history[id]
			if owner == "" {
				owner = "-"
			}
			if record == "" {
				record = "-"
			}
			lines = append(lines, "device/"+id+" "+snap+" "+blob+" "+owner+" "+record)
		}
	}
	sort.Strings(lines)
	return []byte(strings.Join(lines, "\n")), nil
}

type archivedRequest struct {
	Branch string
	Body   json.RawMessage
}

func archiveForIssue(t tokens, branch string, seed []byte) ([]byte, error) {
	if !validBranch.MatchString(branch) {
		return nil, invalid
	}
	body, err := readFile(t.Requests, intake, filename(branch), branch)
	if err != nil {
		return nil, err
	}
	_, reader, err := root(seed)
	if err != nil {
		return nil, err
	}
	defer clear(reader)
	plain, err := decodeRequest(branch, body, reader)
	clear(plain)
	if err != nil {
		return nil, err
	}
	return json.Marshal(archivedRequest{branch, body})
}
func openArchive(data, reader []byte) ([]byte, error) {
	var record archivedRequest
	if json.Unmarshal(data, &record) != nil {
		return nil, invalid
	}
	return decodeRequest(record.Branch, record.Body, reader)
}
