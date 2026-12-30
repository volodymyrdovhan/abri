// Package rules checks rule definitions against the FR-028 contract, compiles their CEL
// conditions and evaluates them per execution context. It receives decoded definitions as values
// and does no file access.
package rules

import "github.com/volodymyrdovhan/abri/internal/facts"

// PackDefinition is a decoded rule pack.
type PackDefinition struct {
	Version string
	Rules   []Definition
	Data    facts.PackData
}

// Definition is one rule as written in the rule pack (data-model.md, Rule).
type Definition struct {
	ID          string   `yaml:"id"`
	Version     int      `yaml:"version"`
	Title       string   `yaml:"title"`
	Category    string   `yaml:"category"`
	Consequence string   `yaml:"consequence"`
	Question    string   `yaml:"question"`
	Applies     Applies  `yaml:"applies"`
	Requires    []string `yaml:"requires"`
	// SubjectKind opts in to one evaluation per fact of this kind in each context.
	SubjectKind string `yaml:"subject_kind,omitempty"`
	// ContextKinds are further fact kinds of the same context that every evaluation of a rule with a
	// SubjectKind can see and cites; the items stay one per subject fact (spec FR-6B03).
	ContextKinds []string `yaml:"context_kinds,omitempty"`
	// EvidenceAtMost caps the evidence of a finding at that state: a guardrail finding rests on what
	// a configuration lacks, so it is inferred at best (spec FR-6B05).
	EvidenceAtMost    string   `yaml:"evidence_at_most,omitempty"`
	Preconditions     []string `yaml:"preconditions"`
	Exclusions        []string `yaml:"exclusions"`
	When              string   `yaml:"when"`
	UnknownWhen       string   `yaml:"unknown_when"`
	OnMissing         string   `yaml:"on_missing"`
	OnConflict        string   `yaml:"on_conflict"`
	Severity          string   `yaml:"severity"`
	SeverityRationale string   `yaml:"severity_rationale"`
	// Impact is what could happen to the person if the configuration is misused or deceived, in
	// plain words (spec FR-618).
	Impact  string  `yaml:"impact"`
	Explain Explain `yaml:"explain"`
	// Item names each fact of a grouped finding; it is required with SubjectKind (spec FR-616).
	Item        Item     `yaml:"item,omitempty"`
	Limitations []string `yaml:"limitations"`
	Sources     []Source `yaml:"sources"`
	Fixtures    Fixtures `yaml:"fixtures"`
}

// Applies says where a rule holds.
type Applies struct {
	Client    string   `yaml:"client"`
	Versions  string   `yaml:"versions"`
	Platforms []string `yaml:"platforms"`
}

// Explain holds the three explanation levels; {name} placeholders are filled from cited facts. For
// a rule with a SubjectKind the texts describe the whole group and may use {context} and {count}
// only; the per-fact wording is in Item.
type Explain struct {
	Simple    string `yaml:"simple"`
	Technical string `yaml:"technical"`
	Expert    string `yaml:"expert"`
}

// Item is the per-fact wording of a grouped finding: the label that names a fact and the detail the
// technical and expert levels add. {name} placeholders are filled from the fact's attributes.
type Item struct {
	Label  string `yaml:"label"`
	Detail string `yaml:"detail"`
}

// Source is an authoritative source with the date it was last reviewed.
type Source struct {
	URL      string `yaml:"url"`
	Section  string `yaml:"section"`
	Reviewed string `yaml:"reviewed"`
}

// Fixtures name the fixtures that prove the rule: at least one each.
type Fixtures struct {
	Positive []string `yaml:"positive"`
	Negative []string `yaml:"negative"`
}
