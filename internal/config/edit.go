package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/melon-tgj/melonarc/internal/rules"
)

// GeneralPatch is the set of [General] values the local API may change.
//
// Pointers keep "absent" distinct from "set to false or empty": a settings
// client that only wants to turn the desktop proxy off must not clear the log
// level as a side effect. The fields are deliberately few; adding another one
// is a validation rule, an edit rule and one more test, not a new transport.
type GeneralPatch struct {
	LogLevel    *string
	SystemProxy *bool
}

// UpdateGeneralFile applies patch to the [General] section of path. The file
// is parsed and validated after the edit, so an invalid patch never replaces a
// loadable configuration on disk. Every other line is kept in place, including
// comments and blank lines, and the write is atomic within the directory.
func UpdateGeneralFile(path string, patch GeneralPatch) error {
	if patch.LogLevel == nil && patch.SystemProxy == nil {
		return errors.New("a settings update must change at least one field")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	updated, err := editGeneral(data, patch)
	if err != nil {
		return err
	}
	cfg, err := Parse(updated)
	if err != nil {
		return fmt.Errorf("validate edited configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate edited configuration: %w", err)
	}
	if err := atomicWrite(path, updated); err != nil {
		return err
	}
	return nil
}

// SubscriptionPatch is one [Subscription] declaration the local API adds.
//
// Interval is a duration rather than a string so a caller cannot smuggle a
// second option or a comment into the line; a zero value means the package
// default of six hours.
type SubscriptionPatch struct {
	Name     string
	URL      string
	Interval time.Duration
}

// ErrConfigChanged reports that the file no longer holds the bytes a caller
// prepared against. The create path maps it to a conflict the client may retry.
var ErrConfigChanged = errors.New("the configuration file changed while the request was in flight")

// SubscriptionConflict reports a name that already carries a different
// declaration. The URL is deliberately left out of the message: it may carry a
// private token, and this error is written to logs and audit records.
type SubscriptionConflict struct {
	Name string
}

func (e *SubscriptionConflict) Error() string {
	return fmt.Sprintf("subscription %q already exists with a different declaration", e.Name)
}

// SubscriptionMissing reports an update to a name the configuration does not
// declare. It is distinct from SubscriptionConflict: a create may add a line,
// an update may only replace one that is already there.
type SubscriptionMissing struct {
	Name string
}

func (e *SubscriptionMissing) Error() string {
	return fmt.Sprintf("subscription %q is not declared", e.Name)
}

// ValidateSubscriptionPatch rejects a declaration that cannot be written as a
// single [Subscription] line and round-trip through Parse unchanged. The rules
// are the same ones the loader applies; a value that fails them must be refused
// with a client error before any network access or file write.
func ValidateSubscriptionPatch(patch SubscriptionPatch) error {
	if err := validName(patch.Name); err != nil {
		return err
	}
	if strings.ContainsAny(patch.Name, "=\r\n") {
		return fmt.Errorf("name %q cannot be written as a single key", patch.Name)
	}
	if strings.IndexFunc(patch.URL, func(r rune) bool {
		return r <= 0x20 || r == 0x7f || r == '"' || r == '\r' || r == '\n'
	}) >= 0 {
		return fmt.Errorf("the url contains a character that cannot be written on one line")
	}
	if err := validSubscriptionURL(patch.URL); err != nil {
		return err
	}
	interval := patch.Interval
	if interval == 0 {
		interval = defaultSubscriptionInterval
	}
	if interval < minSubscriptionInterval {
		return fmt.Errorf("interval must be at least %s", minSubscriptionInterval)
	}
	return nil
}

// EditSubscription returns the text with the declaration added. It reports
// changed=false when the name already carries exactly the same declaration, so
// a retried create is idempotent without rewriting the file. A name with a
// different declaration is a SubscriptionConflict.
func EditSubscription(data []byte, patch SubscriptionPatch) ([]byte, bool, error) {
	if err := ValidateSubscriptionPatch(patch); err != nil {
		return nil, false, err
	}
	interval := patch.Interval
	if interval == 0 {
		interval = defaultSubscriptionInterval
	}
	lines := splitLines(data)
	section := -1
	for i, line := range lines {
		text := cleanLine(line.text)
		if !strings.HasPrefix(text, "[") {
			continue
		}
		name, err := parseSectionHeader(text)
		if err != nil {
			return nil, false, fmt.Errorf("line %d: %w", line.number, err)
		}
		if strings.EqualFold(name, sectionSubscription) {
			section = i
			break
		}
	}
	line := fmt.Sprintf("%s = %s interval=%d", patch.Name, patch.URL, int64(interval/time.Second))
	if section >= 0 {
		end := len(lines)
		for i := section + 1; i < len(lines); i++ {
			text := cleanLine(lines[i].text)
			if strings.HasPrefix(text, "[") {
				if _, err := parseSectionHeader(text); err != nil {
					return nil, false, fmt.Errorf("line %d: %w", lines[i].number, err)
				}
				end = i
				break
			}
			key, value, ok := splitKeyValue(text)
			if !ok || !strings.EqualFold(key, patch.Name) {
				continue
			}
			existing, err := parseSubscription(key, value, lines[i].number)
			if err != nil {
				return nil, false, fmt.Errorf("line %d: %w", lines[i].number, err)
			}
			if existing.URL == patch.URL && existing.Interval == interval {
				return data, false, nil
			}
			return nil, false, &SubscriptionConflict{Name: patch.Name}
		}
		tail := append([]sourceLine{{text: line}}, lines[section+1:end]...)
		lines = append(lines[:section+1], append(tail, lines[end:]...)...)
	} else {
		if len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1].text) != "" {
			lines = append(lines, sourceLine{})
		}
		lines = append(lines, sourceLine{text: "[Subscription]"}, sourceLine{text: line})
	}
	updated := []byte(strings.Join(plainLines(lines), "\n"))
	cfg, err := Parse(updated)
	if err != nil {
		return nil, false, fmt.Errorf("validate edited configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, false, fmt.Errorf("validate edited configuration: %w", err)
	}
	return updated, true, nil
}

// EditExistingSubscription returns the text with one declared [Subscription]
// replaced. Unlike EditSubscription it never appends a line: a name the section
// does not declare is a SubscriptionMissing, and the name itself stays the
// identity of the line. The key's spelling, indentation and trailing comment
// are kept, as is every other line and its position. changed=false means the
// declaration already holds exactly these values, so the caller neither writes
// the file nor rebuilds anything.
func EditExistingSubscription(data []byte, patch SubscriptionPatch) ([]byte, bool, error) {
	if err := ValidateSubscriptionPatch(patch); err != nil {
		return nil, false, err
	}
	interval := patch.Interval
	if interval == 0 {
		interval = defaultSubscriptionInterval
	}
	lines := splitLines(data)
	section, end, err := subscriptionSection(lines)
	if err != nil {
		return nil, false, err
	}
	if section < 0 {
		return nil, false, &SubscriptionMissing{Name: patch.Name}
	}
	for i := section + 1; i < end; i++ {
		text := cleanLine(lines[i].text)
		key, value, ok := splitKeyValue(text)
		if !ok || !strings.EqualFold(key, patch.Name) {
			continue
		}
		existing, err := parseSubscription(key, value, lines[i].number)
		if err != nil {
			return nil, false, fmt.Errorf("line %d: %w", lines[i].number, err)
		}
		if existing.URL == patch.URL && existing.Interval == interval {
			return data, false, nil
		}
		valueText := fmt.Sprintf("%s interval=%d", patch.URL, int64(interval/time.Second))
		lines[i].text = replaceValue(lines[i].text, valueText)
		updated := []byte(strings.Join(plainLines(lines), "\n"))
		cfg, err := Parse(updated)
		if err != nil {
			return nil, false, fmt.Errorf("validate edited configuration: %w", err)
		}
		if err := cfg.Validate(); err != nil {
			return nil, false, fmt.Errorf("validate edited configuration: %w", err)
		}
		return updated, true, nil
	}
	return nil, false, &SubscriptionMissing{Name: patch.Name}
}

// RemoveSubscription returns the text with one declared [Subscription] line
// removed. A name the section does not declare is a SubscriptionMissing, so
// removal never doubles as a create or an update. Every other line keeps its
// position and content, including comments. The result is parsed and validated
// again: a removal that would leave a configuration pointing at the vanished
// group must not reach the file.
func RemoveSubscription(data []byte, name string) ([]byte, error) {
	lines := splitLines(data)
	section, end, err := subscriptionSection(lines)
	if err != nil {
		return nil, err
	}
	if section < 0 {
		return nil, &SubscriptionMissing{Name: name}
	}
	for i := section + 1; i < end; i++ {
		key, _, ok := splitKeyValue(cleanLine(lines[i].text))
		if !ok || !strings.EqualFold(key, name) {
			continue
		}
		kept := make([]sourceLine, 0, len(lines)-1)
		kept = append(kept, lines[:i]...)
		kept = append(kept, lines[i+1:]...)
		updated := []byte(strings.Join(plainLines(kept), "\n"))
		cfg, err := Parse(updated)
		if err != nil {
			return nil, fmt.Errorf("validate edited configuration: %w", err)
		}
		if err := cfg.Validate(); err != nil {
			return nil, fmt.Errorf("validate edited configuration: %w", err)
		}
		return updated, nil
	}
	return nil, &SubscriptionMissing{Name: name}
}

// subscriptionSection reports the index of the [Subscription] header and the
// first line after its section, or -1 when the file declares none. It is the
// one place a subscription edit finds its section, so replacement and removal
// agree on where the section starts and ends.
func subscriptionSection(lines []sourceLine) (int, int, error) {
	for i, line := range lines {
		text := cleanLine(line.text)
		if !strings.HasPrefix(text, "[") {
			continue
		}
		name, err := parseSectionHeader(text)
		if err != nil {
			return 0, 0, fmt.Errorf("line %d: %w", line.number, err)
		}
		if !strings.EqualFold(name, sectionSubscription) {
			continue
		}
		for j := i + 1; j < len(lines); j++ {
			t := cleanLine(lines[j].text)
			if !strings.HasPrefix(t, "[") {
				continue
			}
			if _, err := parseSectionHeader(t); err != nil {
				return 0, 0, fmt.Errorf("line %d: %w", lines[j].number, err)
			}
			return i, j, nil
		}
		return i, len(lines), nil
	}
	return -1, 0, nil
}

// CheckFileVersion reports whether path still holds expected bytes. A create
// calls it inside the daemon's commit section, before writing and installing,
// so a concurrent hand edit cannot be overwritten by a stale declaration.
func CheckFileVersion(path string, expected []byte) error {
	current, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	if !bytes.Equal(current, expected) {
		return ErrConfigChanged
	}
	return nil
}

// ReplaceFile writes updated to path only when the file still holds expected.
// The candidate is parsed and validated again at the commit point, so a failed
// create never leaves a configuration the next startup would refuse.
func ReplaceFile(path string, expected, updated []byte) error {
	current, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read configuration: %w", err)
	}
	if !bytes.Equal(current, expected) {
		return ErrConfigChanged
	}
	cfg, err := Parse(updated)
	if err != nil {
		return fmt.Errorf("validate edited configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("validate edited configuration: %w", err)
	}
	return atomicWrite(path, updated)
}

// editGeneral returns the patched text without touching the file. It is a
// function of its arguments so the line rules can be tested without a disk.
func editGeneral(data []byte, patch GeneralPatch) ([]byte, error) {
	lines := splitLines(data)
	general := -1
	for i, line := range lines {
		text := cleanLine(line.text)
		if !strings.HasPrefix(text, "[") {
			continue
		}
		name, err := parseSectionHeader(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line.number, err)
		}
		if strings.EqualFold(name, "General") {
			general = i
			break
		}
	}
	if general < 0 {
		return nil, errors.New("the configuration has no [General] section")
	}

	foundLog := false
	foundProxy := false
	end := len(lines)
	for i := general + 1; i < len(lines); i++ {
		text := cleanLine(lines[i].text)
		if strings.HasPrefix(text, "[") {
			if _, err := parseSectionHeader(text); err != nil {
				return nil, fmt.Errorf("line %d: %w", lines[i].number, err)
			}
			end = i
			break
		}
		key, _, ok := splitKeyValue(cleanLine(lines[i].text))
		if !ok {
			continue
		}
		lower := strings.ToLower(key)
		switch lower {
		case "log-level":
			if patch.LogLevel == nil || foundLog {
				continue
			}
			lines[i].text = replaceValue(lines[i].text, *patch.LogLevel)
			foundLog = true
		case "system-proxy":
			if patch.SystemProxy == nil || foundProxy {
				continue
			}
			value := "off"
			if *patch.SystemProxy {
				value = "on"
			}
			lines[i].text = replaceValue(lines[i].text, value)
			foundProxy = true
		}
	}

	// Missing keys are inserted after the section header in a fixed order, so
	// two clients writing different fields do not produce different layouts.
	var inserted []sourceLine
	if patch.LogLevel != nil && !foundLog {
		inserted = append(inserted, sourceLine{text: "log-level = " + *patch.LogLevel})
	}
	if patch.SystemProxy != nil && !foundProxy {
		value := "off"
		if *patch.SystemProxy {
			value = "on"
		}
		inserted = append(inserted, sourceLine{text: "system-proxy = " + value})
	}
	if len(inserted) > 0 {
		tail := append([]sourceLine{}, inserted...)
		tail = append(tail, lines[general+1:end]...)
		lines = append(lines[:general+1], append(tail, lines[end:]...)...)
	}
	return []byte(strings.Join(plainLines(lines), "\n")), nil
}

// replaceValue keeps the key and any trailing comment of a line. Only the
// value between the first "=" and the comment is replaced.
func replaceValue(raw, value string) string {
	equal := strings.IndexByte(raw, '=')
	if equal < 0 {
		return raw
	}
	prefix := strings.TrimRight(raw[:equal], " \t") + " = "
	remainder := raw[equal+1:]
	inQuotes := false
	for i := 1; i < len(remainder); i++ {
		switch remainder[i] {
		case '"':
			inQuotes = !inQuotes
		case '#', ';':
			if !inQuotes && (remainder[i-1] == ' ' || remainder[i-1] == '\t') {
				return prefix + value + " " + strings.TrimLeft(remainder[i:], " \t")
			}
		}
	}
	return prefix + value
}

func plainLines(lines []sourceLine) []string {
	out := make([]string, len(lines))
	for i, line := range lines {
		out[i] = line.text
	}
	return out
}

// FinalTargetPatch names the FINAL target a write wants in force.
type FinalTargetPatch struct {
	Target string
}

// FinalTargetPreview describes the one FINAL line a write may edit.
type FinalTargetPreview struct {
	Version        string
	CurrentTarget  string
	FrontRuleCount int
	HasFinal       bool
	FinalIsLast    bool
	FinalLine      int
	FinalRuleCount int
}

// ConfigVersion identifies one exact configuration file content.
func ConfigVersion(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// NormalizeFinalTarget validates and canonicalizes one FINAL target. Built-in
// actions get their canonical spelling; named targets keep their configured
// case so a client can round-trip the stable identifier it read from the API.
func NormalizeFinalTarget(target string) (string, error) {
	return normalizeFinalTarget(target)
}

func normalizeFinalTarget(target string) (string, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return "", errors.New("target is required")
	}
	rule, err := rules.ParseRule("FINAL," + target)
	if err != nil {
		return "", err
	}
	switch {
	case strings.EqualFold(rule.Target, TargetDirect):
		rule.Target = TargetDirect
	case strings.EqualFold(rule.Target, TargetReject):
		rule.Target = TargetReject
	}
	return rule.Target, nil
}

// PreviewFinalTarget reads the main configuration text and reports the unique
// FINAL line that a default-route write would edit. The version is derived from
// the same bytes, so a later submit can prove it is editing that exact file.
func PreviewFinalTarget(data []byte) (FinalTargetPreview, error) {
	lines := splitLines(data)
	preview := FinalTargetPreview{Version: ConfigVersion(data)}
	ruleSection := -1
	end := len(lines)
	for i, line := range lines {
		text := cleanLine(line.text)
		if !strings.HasPrefix(text, "[") {
			continue
		}
		name, err := parseSectionHeader(text)
		if err != nil {
			return FinalTargetPreview{}, fmt.Errorf("line %d: %w", line.number, err)
		}
		if !strings.EqualFold(name, sectionRule) {
			continue
		}
		ruleSection = i
		for j := i + 1; j < len(lines); j++ {
			t := cleanLine(lines[j].text)
			if !strings.HasPrefix(t, "[") {
				continue
			}
			if _, err := parseSectionHeader(t); err != nil {
				return FinalTargetPreview{}, fmt.Errorf("line %d: %w", lines[j].number, err)
			}
			end = j
			break
		}
		break
	}
	if ruleSection < 0 {
		return FinalTargetPreview{}, errors.New("the configuration has no [Rule] section")
	}
	lastRuleIndex := -1
	for i := ruleSection + 1; i < end; i++ {
		text := cleanLine(lines[i].text)
		if text == "" {
			continue
		}
		if _, isSet, err := parseRuleOrSet(text); err != nil {
			return FinalTargetPreview{}, fmt.Errorf("line %d: %w", lines[i].number, err)
		} else if isSet {
			continue
		}
		lastRuleIndex = i
		rule, err := rules.ParseRule(text)
		if err != nil {
			return FinalTargetPreview{}, fmt.Errorf("line %d: %w", lines[i].number, err)
		}
		if rule.Kind == rules.KindFinal {
			preview.FinalRuleCount++
			preview.HasFinal = true
			normalized, nerr := normalizeFinalTarget(rule.Target)
			if nerr != nil {
				preview.CurrentTarget = strings.TrimSpace(rule.Target)
			} else {
				preview.CurrentTarget = normalized
			}
			preview.FinalLine = lines[i].number
		}
	}
	if !preview.HasFinal {
		return preview, nil
	}
	if preview.FinalRuleCount != 1 {
		preview.FinalIsLast = false
		return preview, nil
	}
	// The editable FINAL must also be the last rule line in [Rule].
	for i := ruleSection + 1; i < end; i++ {
		text := cleanLine(lines[i].text)
		if text == "" {
			continue
		}
		if _, isSet, err := parseRuleOrSet(text); err != nil {
			return FinalTargetPreview{}, fmt.Errorf("line %d: %w", lines[i].number, err)
		} else if isSet {
			continue
		}
		if i == lastRuleIndex {
			rule, err := rules.ParseRule(text)
			if err != nil {
				return FinalTargetPreview{}, fmt.Errorf("line %d: %w", lines[i].number, err)
			}
			preview.FinalIsLast = rule.Kind == rules.KindFinal
		} else {
			preview.FrontRuleCount++
		}
	}
	return preview, nil
}

func parseRuleOrSet(text string) (rule *rules.Rule, isSet bool, err error) {
	if strings.HasPrefix(strings.ToLower(text), ruleSetKeyword) {
		return nil, true, nil
	}
	r, err := rules.ParseRule(text)
	if err != nil {
		return nil, false, err
	}
	return r, false, nil
}

// EditFinalTarget returns the config text with the unique trailing FINAL rule
// retargeted. It preserves comments, empty lines and front rules. changed is
// false when the FINAL target already matches.
func EditFinalTarget(data []byte, patch FinalTargetPatch) ([]byte, bool, error) {
	target, err := normalizeFinalTarget(patch.Target)
	if err != nil {
		return nil, false, err
	}
	preview, err := PreviewFinalTarget(data)
	if err != nil {
		return nil, false, err
	}
	switch {
	case !preview.HasFinal:
		return nil, false, errors.New("the configuration has no FINAL rule")
	case preview.FinalRuleCount != 1:
		return nil, false, errors.New("the configuration has more than one FINAL rule")
	case !preview.FinalIsLast:
		return nil, false, errors.New("the FINAL rule must be the last rule")
	}
	current, _ := normalizeFinalTarget(preview.CurrentTarget)
	if current == target {
		return data, false, nil
	}

	lines := splitLines(data)
	ruleSection := -1
	end := len(lines)
	for i, line := range lines {
		text := cleanLine(line.text)
		if !strings.HasPrefix(text, "[") {
			continue
		}
		name, err := parseSectionHeader(text)
		if err != nil {
			return nil, false, fmt.Errorf("line %d: %w", line.number, err)
		}
		if !strings.EqualFold(name, sectionRule) {
			continue
		}
		ruleSection = i
		for j := i + 1; j < len(lines); j++ {
			t := cleanLine(lines[j].text)
			if !strings.HasPrefix(t, "[") {
				continue
			}
			if _, err := parseSectionHeader(t); err != nil {
				return nil, false, fmt.Errorf("line %d: %w", lines[j].number, err)
			}
			end = j
			break
		}
		break
	}
	if ruleSection < 0 {
		return nil, false, errors.New("the configuration has no [Rule] section")
	}

	replaced := false
	for i := ruleSection + 1; i < end; i++ {
		text := cleanLine(lines[i].text)
		if text == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(text), ruleSetKeyword) {
			continue
		}
		rule, err := rules.ParseRule(text)
		if err != nil {
			return nil, false, fmt.Errorf("line %d: %w", lines[i].number, err)
		}
		if rule.Kind != rules.KindFinal {
			continue
		}
		lines[i].text = replaceRuleTarget(lines[i].text, target)
		replaced = true
		break
	}
	if !replaced {
		return nil, false, errors.New("the configuration has no FINAL rule")
	}
	updated := []byte(strings.Join(plainLines(lines), "\n"))
	cfg, err := Parse(updated)
	if err != nil {
		return nil, false, fmt.Errorf("validate edited configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, false, fmt.Errorf("validate edited configuration: %w", err)
	}
	return updated, true, nil
}

func replaceRuleTarget(raw, target string) string {
	// Preserve any trailing comment while replacing the rule text.
	cleaned := raw
	inQuotes := false
	commentAt := -1
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '"':
			inQuotes = !inQuotes
		case '#', ';':
			if !inQuotes && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
				commentAt = i
				cleaned = raw[:i]
				goto done
			}
		}
	}
done:
	_ = cleaned
	prefixLen := len(raw)
	trimmedRight := strings.TrimRight(raw, " \t")
	if commentAt >= 0 {
		prefixLen = commentAt
		trimmedRight = strings.TrimRight(raw[:commentAt], " \t")
	} else {
		prefixLen = len(trimmedRight)
	}
	// Keep leading indentation.
	leading := trimmedRight[:len(trimmedRight)-len(strings.TrimLeft(trimmedRight, " \t"))]
	newLine := leading + "FINAL," + target
	if commentAt >= 0 {
		comment := strings.TrimLeft(raw[commentAt:], " \t")
		return newLine + " " + comment
	}
	if prefixLen < len(raw) {
		return newLine + raw[prefixLen:]
	}
	return newLine
}

// atomicWrite replaces path through a new file in the same directory. The new
// file is private until rename; the mode of an existing configuration is kept
// so an editor's permissions do not change behind its back.
func atomicWrite(path string, data []byte) error {
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".melonarc-config-*")
	if err != nil {
		return fmt.Errorf("create temporary configuration: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return fmt.Errorf("set configuration mode: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("write configuration: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return fmt.Errorf("sync configuration: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close configuration: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace configuration: %w", err)
	}
	return nil
}
