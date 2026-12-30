// Package lazypattern defers compiled expressions until a command needs them.
package lazypattern

import (
	"regexp"
	"sync"
)

// Regexp shares a single compiled expression across copies and goroutines.
type Regexp struct{ get func() *regexp.Regexp }

// New defers compiling a constant pattern until its first use.
func New(pattern string) Regexp {
	return Regexp{get: sync.OnceValue(func() *regexp.Regexp { return regexp.MustCompile(pattern) })}
}

func (r Regexp) Match(s []byte) bool                    { return r.get().Match(s) }
func (r Regexp) MatchString(s string) bool              { return r.get().MatchString(s) }
func (r Regexp) FindString(s string) string             { return r.get().FindString(s) }
func (r Regexp) FindAllString(s string, n int) []string { return r.get().FindAllString(s, n) }
func (r Regexp) FindStringIndex(s string) []int         { return r.get().FindStringIndex(s) }
func (r Regexp) FindStringSubmatch(s string) []string   { return r.get().FindStringSubmatch(s) }
func (r Regexp) FindAllStringSubmatch(s string, n int) [][]string {
	return r.get().FindAllStringSubmatch(s, n)
}
func (r Regexp) FindAllStringIndex(s string, n int) [][]int { return r.get().FindAllStringIndex(s, n) }
func (r Regexp) FindAllSubmatchIndex(s []byte, n int) [][]int {
	return r.get().FindAllSubmatchIndex(s, n)
}
func (r Regexp) FindSubmatch(s []byte) [][]byte        { return r.get().FindSubmatch(s) }
func (r Regexp) ReplaceAllString(s, rep string) string { return r.get().ReplaceAllString(s, rep) }
func (r Regexp) Split(s string, n int) []string        { return r.get().Split(s, n) }

// Compiled returns the shared expression for callers that take *regexp.Regexp.
func (r Regexp) Compiled() *regexp.Regexp { return r.get() }
