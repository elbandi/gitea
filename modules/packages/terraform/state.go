// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package terraform

import (
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"unicode"

	"gitea.dev/modules/jsonlimit"
	"gitea.dev/modules/util"
)

var (
	ErrInvalidName     = errors.New("terraform name is invalid")
	ErrInvalidFilename = errors.New("terraform state name is invalid")
)

var globalVars = sync.OnceValue(func() (ret struct {
	nameRe *regexp.Regexp
	fileRe *regexp.Regexp
},
) {
	ret.nameRe = regexp.MustCompile(`\A[-_+.\w]+\z`)
	ret.fileRe = regexp.MustCompile(`\A[-_+=:;.()\[\]{}~!@#$%^& \w]+\z`)
	return ret
})

func IsValidPackageName(packageName string) bool {
	if len(packageName) == 1 && !unicode.IsLetter(rune(packageName[0])) && !unicode.IsNumber(rune(packageName[0])) {
		return false
	}
	return globalVars().nameRe.MatchString(packageName) && packageName != ".."
}

func isValidFileName(filename string) bool {
	return globalVars().fileRe.MatchString(filename) &&
		strings.TrimSpace(filename) == filename &&
		filename != "." && filename != ".."
}

func ValidateAddress(name, filename string) error {
	if !IsValidPackageName(name) {
		return ErrInvalidName
	}
	if !isValidFileName(filename) {
		return ErrInvalidFilename
	}
	return nil
}

// Note: this is a subset of the Terraform state file format as the full one has two forms.
// If needed, it can be expanded in the future.

type State struct {
	Serial  uint64 `json:"serial"`
	Lineage string `json:"lineage"`
}

// ParseState parses the required parts of Terraform state file
func ParseState(r io.Reader) (*State, error) {
	var state State
	err := jsonlimit.DecodeWithLimit(r, 100*1024*1024, &state)
	if err != nil {
		return nil, err
	}
	// Serial starts at 1; 0 means it wasn't set in the state file
	if state.Serial == 0 {
		return nil, util.NewInvalidArgumentErrorf("state serial is missing")
	}
	// Lineage should always be set
	if state.Lineage == "" {
		return nil, util.NewInvalidArgumentErrorf("state lineage is missing")
	}

	return &state, nil
}
