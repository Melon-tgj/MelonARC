package sysproxy

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeNetworkSetup is a networksetup that keeps one proxy setting per network
// service in memory and answers from it. The answers are the text the real tool
// prints, so the backend's parsing is exercised rather than bypassed, and a
// write is visible to the read that follows it.
type fakeNetworkSetup struct {
	// serviceLines is what -listallnetworkservices prints, header line
	// included; an asterisk marks a disabled service.
	serviceLines []string
	state        map[string]*serviceProxy
	// calls is every command line, in order.
	calls []string
	// failFrom makes every mutating call fail from the nth one on, counted
	// from 1. Zero fails nothing.
	failFrom int
	// failAt makes only the nth mutating call fail, so the rollback still has a
	// working tool. Zero fails nothing.
	failAt int
	// mutations counts the mutating calls seen, for failFrom and failAt.
	mutations int
	// block makes a mutating call wait for its context to end: the
	// authorisation dialog nobody answers.
	block bool
	// afterWrite runs after a successful mutating call, so a test can change
	// the in-memory setting while a takeover is still in progress.
	afterWrite func(n int)
	// failGet makes one getter refuse to answer, so a rollback cannot check
	// who owns the field it is about to put back.
	failGet string
}

func newFakeNetworkSetup() *fakeNetworkSetup {
	return &fakeNetworkSetup{
		serviceLines: []string{
			"An asterisk (*) denotes that a network service is disabled.",
			"Wi-Fi",
			"*Bridge",
			"Ethernet",
		},
		state: map[string]*serviceProxy{
			"Wi-Fi": {
				pacOn:  true,
				pacURL: "http://config.corp/proxy.pac",
				web:    proxyValue{enabled: true, host: "proxy.corp", port: 8080},
				bypass: []string{"corp.local", "*.internal"},
			},
			"Ethernet": {},
		},
	}
}

func (f *fakeNetworkSetup) service(name string) (*serviceProxy, error) {
	current, ok := f.state[name]
	if !ok {
		return nil, fmt.Errorf("unknown network service %q", name)
	}
	return current, nil
}

func (f *fakeNetworkSetup) run(ctx context.Context, name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	if len(args) == 0 {
		return "", errors.New("no arguments")
	}
	if !strings.HasPrefix(args[0], "-set") {
		return f.read(args)
	}
	f.mutations++
	if f.failFrom > 0 && f.mutations >= f.failFrom {
		return "", errors.New("the setting was refused")
	}
	if f.failAt > 0 {
		f.failAt--
		if f.failAt == 0 {
			return "", errors.New("the setting was refused")
		}
	}
	if f.block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if err := f.write(args); err != nil {
		return "", err
	}
	if f.afterWrite != nil {
		f.afterWrite(f.mutations)
	}
	return "", nil
}

// read answers one getter the way the tool does.
func (f *fakeNetworkSetup) read(args []string) (string, error) {
	if args[0] == f.failGet {
		return "", errors.New("the getter was refused")
	}
	switch args[0] {
	case "-listallnetworkservices":
		return strings.Join(f.serviceLines, "\n") + "\n", nil
	case "-getautoproxyurl":
		current, err := f.service(args[1])
		if err != nil {
			return "", err
		}
		enabled := "No"
		if current.pacOn {
			enabled = "Yes"
		}
		return "URL: " + current.pacURL + "\nEnabled: " + enabled + "\n", nil
	case "-getproxyautodiscovery":
		current, err := f.service(args[1])
		if err != nil {
			return "", err
		}
		return "Auto Proxy Discovery: " + switchWord(current.autoDiscovery) + "\n", nil
	case "-getwebproxy", "-getsecurewebproxy", "-getsocksfirewallproxy":
		current, err := f.service(args[1])
		if err != nil {
			return "", err
		}
		proxy, auth := current.web, current.webAuth
		switch args[0] {
		case "-getsecurewebproxy":
			proxy, auth = current.secure, current.secureAuth
		case "-getsocksfirewallproxy":
			proxy, auth = current.socks, current.socksAuth
		}
		enabled := "No"
		if proxy.enabled {
			enabled = "Yes"
		}
		authenticated := "0"
		if auth {
			authenticated = "1"
		}
		return "Enabled: " + enabled + "\nServer: " + proxy.host + "\nPort: " + strconv.Itoa(proxy.port) +
			"\nAuthenticated Proxy Enabled: " + authenticated + "\n", nil
	case "-getproxybypassdomains":
		current, err := f.service(args[1])
		if err != nil {
			return "", err
		}
		if len(current.bypass) == 0 {
			return "There aren't any bypass domains set on \"" + args[1] + "\".\n", nil
		}
		// The real tool prints one entry per line, with no label.
		return strings.Join(current.bypass, "\n") + "\n", nil
	}
	return "", fmt.Errorf("unsupported getter %q", args[0])
}

// write applies one setter to the in-memory setting.
func (f *fakeNetworkSetup) write(args []string) error {
	if len(args) < 3 {
		return fmt.Errorf("%q needs a service and a value", args[0])
	}
	current, err := f.service(args[1])
	if err != nil {
		return err
	}
	switch args[0] {
	case "-setautoproxystate":
		current.pacOn = args[2] == "on"
	case "-setproxyautodiscovery":
		current.autoDiscovery = args[2] == "on"
	case "-setwebproxy", "-setsecurewebproxy", "-setsocksfirewallproxy":
		if len(args) != 4 {
			return fmt.Errorf("%q needs a host and a port", args[0])
		}
		port, err := strconv.Atoi(args[3])
		if err != nil {
			return fmt.Errorf("%q has no usable port: %w", args[0], err)
		}
		proxy := proxyValue{enabled: true, host: args[2], port: port}
		switch args[0] {
		case "-setwebproxy":
			current.web = proxy
		case "-setsecurewebproxy":
			current.secure = proxy
		default:
			current.socks = proxy
		}
	case "-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate":
		on := args[2] == "on"
		switch args[0] {
		case "-setwebproxystate":
			current.web.enabled = on
		case "-setsecurewebproxystate":
			current.secure.enabled = on
		default:
			current.socks.enabled = on
		}
	case "-setproxybypassdomains":
		if args[2] == "Empty" {
			current.bypass = nil
			break
		}
		current.bypass = append([]string{}, args[2:]...)
	default:
		return fmt.Errorf("unsupported setter %q", args[0])
	}
	return nil
}

// switchWord spells a switch the way the discovery getter does.
func switchWord(on bool) string {
	if on {
		return "On"
	}
	return "Off"
}

// writesOf filters the recorded calls down to the ones that changed something.
func (f *fakeNetworkSetup) writesOf(service string) []string {
	var out []string
	for _, call := range f.calls {
		if strings.HasPrefix(call, "networksetup -set") && strings.Contains(call, " "+service+" ") {
			out = append(out, call)
		}
	}
	return out
}

// TestNetworkSetupApplyTakesOverEveryEnabledService checks what a takeover
// writes: every enabled service, the automatic configuration switched off first,
// the three addresses, the bypass list, and the switches last.
func TestNetworkSetupApplyTakesOverEveryEnabledService(t *testing.T) {
	fake := newFakeNetworkSetup()
	backend := newNetworkSetup(fake.run)

	err := backend.Apply(context.Background(), Settings{
		HTTP:   "127.0.0.1:7890",
		SOCKS5: "127.0.0.1:7891",
		Bypass: []string{"*.internal"},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	want := []string{
		"networksetup -setautoproxystate Wi-Fi off",
		"networksetup -setproxyautodiscovery Wi-Fi off",
		"networksetup -setproxybypassdomains Wi-Fi localhost 127.0.0.1 ::1 *.internal",
		"networksetup -setwebproxy Wi-Fi 127.0.0.1 7890",
		"networksetup -setwebproxystate Wi-Fi on",
		"networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 7890",
		"networksetup -setsecurewebproxystate Wi-Fi on",
		"networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 7891",
		"networksetup -setsocksfirewallproxystate Wi-Fi on",
	}
	got := fake.writesOf("Wi-Fi")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("writes for Wi-Fi:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// The second service is taken over too, and the disabled one is not.
	if writes := fake.writesOf("Ethernet"); len(writes) != len(want) {
		t.Errorf("Ethernet got %d writes, want %d:\n%s", len(writes), len(want), strings.Join(writes, "\n"))
	}
	for _, call := range fake.calls {
		if strings.Contains(call, "Bridge") {
			t.Errorf("a disabled service was touched: %q", call)
		}
	}

	// The machine now points at the listeners, and the script that was there is
	// off rather than competing with them.
	state := fake.state["Wi-Fi"]
	if !state.web.enabled || state.web.host != "127.0.0.1" || state.web.port != 7890 {
		t.Errorf("web proxy = %+v", state.web)
	}
	if !state.socks.enabled || state.socks.port != 7891 {
		t.Errorf("socks proxy = %+v", state.socks)
	}
	if state.pacOn {
		t.Error("the proxy auto-config script is still on")
	}
	if strings.Join(state.bypass, ",") != "localhost,127.0.0.1,::1,*.internal" {
		t.Errorf("bypass = %v", state.bypass)
	}
}

// TestNetworkSetupPlanRecordsWhatWasThere pins the snapshot: one field per part
// of the setting, per service, with the value in force before the takeover and
// the value this program will write.
func TestNetworkSetupPlanRecordsWhatWasThere(t *testing.T) {
	fake := newFakeNetworkSetup()
	snap, err := newNetworkSetup(fake.run).Plan(context.Background(), Settings{
		HTTP:   "127.0.0.1:7890",
		SOCKS5: "127.0.0.1:7891",
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	var wifi []Field
	for _, f := range snap.Fields {
		if f.Service == "Wi-Fi" {
			wifi = append(wifi, f)
		}
	}
	wantKeys := []string{keyAutoProxyState, keyAutoProxyURL, keyAutoDiscovery, keyBypass, keyWeb, keySecureWeb, keySOCKS}
	if len(wifi) != len(wantKeys) {
		t.Fatalf("Wi-Fi fields = %d, want %d: %+v", len(wifi), len(wantKeys), wifi)
	}
	for i, key := range wantKeys {
		if wifi[i].Key != key {
			t.Fatalf("field %d is %q, want %q (the write order is the contract)", i, wifi[i].Key, key)
		}
	}
	before := map[string]string{
		keyAutoProxyState: "on",
		keyAutoProxyURL:   "http://config.corp/proxy.pac",
		keyAutoDiscovery:  "off",
		keyWeb:            "on|proxy.corp|8080",
		keySecureWeb:      "off||0",
		keySOCKS:          "off||0",
		keyBypass:         "corp.local,*.internal",
	}
	written := map[string]string{
		keyAutoProxyState: "off",
		keyAutoDiscovery:  "off",
		keyWeb:            "on|127.0.0.1|7890",
		keySecureWeb:      "on|127.0.0.1|7890",
		keySOCKS:          "on|127.0.0.1|7891",
		keyBypass:         "localhost,127.0.0.1,::1",
	}
	for _, f := range wifi {
		if f.Before != before[f.Key] {
			t.Errorf("%s before = %q, want %q", f.Key, f.Before, before[f.Key])
		}
		if want, ok := written[f.Key]; ok && f.Written != want {
			t.Errorf("%s written = %q, want %q", f.Key, f.Written, want)
		}
	}
	if !wifi[1].Observed {
		t.Error("the proxy auto-config address is not marked as recorded only")
	}
	// Ethernet had nothing configured: the plan still records the absence of a
	// proxy as a value, so a restore knows what to put back.
	for _, f := range snap.Fields {
		if f.Service == "Ethernet" && f.Key == keyWeb && f.Before != "off||0" {
			t.Errorf("an untouched service recorded %q", f.Before)
		}
	}
}

// TestNetworkSetupApplyTurnsOffTheProxyItWasNotGiven checks a configuration with
// one listener: the other proxy is switched off, and its address is left alone.
func TestNetworkSetupApplyTurnsOffTheProxyItWasNotGiven(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.state["Wi-Fi"].socks = proxyValue{enabled: true, host: "socks.corp", port: 1080}

	if err := newNetworkSetup(fake.run).Apply(context.Background(), Settings{HTTP: "127.0.0.1:7890"}); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	got := strings.Join(fake.writesOf("Wi-Fi"), "\n")
	if !strings.Contains(got, "networksetup -setsocksfirewallproxystate Wi-Fi off") {
		t.Errorf("the socks proxy was left on:\n%s", got)
	}
	if strings.Contains(got, "-setsocksfirewallproxy Wi-Fi") {
		t.Errorf("an address was written for a proxy that is not configured:\n%s", got)
	}
	if state := fake.state["Wi-Fi"].socks; state.enabled || state.host != "socks.corp" || state.port != 1080 {
		t.Errorf("the socks address was not kept: %+v", state)
	}
}

// TestNetworkSetupRollbackPutsBackWhatItWrote is the property the package
// exists for: a write that fails in the middle leaves the machine as it was.
func TestNetworkSetupRollbackPutsBackWhatItWrote(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 5 // the first four writes succeed, the fifth is refused
	backend := newNetworkSetup(fake.run)

	err := backend.Apply(context.Background(), Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"})
	if err == nil {
		t.Fatal("Apply succeeded although a write failed")
	}
	if !strings.Contains(err.Error(), "previous settings were restored") {
		t.Errorf("the error does not say the setting was put back: %v", err)
	}
	if errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("a rollback that worked was reported as incomplete: %v", err)
	}

	state := fake.state["Wi-Fi"]
	if state.web.enabled != true || state.web.host != "proxy.corp" || state.web.port != 8080 {
		t.Errorf("the web proxy was not put back: %+v", state.web)
	}
	if !state.pacOn || state.pacURL != "http://config.corp/proxy.pac" {
		t.Errorf("the proxy auto-config script was not put back: on=%v url=%q", state.pacOn, state.pacURL)
	}
	if strings.Join(state.bypass, ",") != "corp.local,*.internal" {
		t.Errorf("the bypass list was not put back: %v", state.bypass)
	}
	if state.secure.enabled || state.socks.enabled {
		t.Errorf("a proxy that was off is on: secure=%+v socks=%+v", state.secure, state.socks)
	}
}

// TestNetworkSetupReportsAnIncompleteRollback is the case that decides whether
// the next start can still put the machine back: the write failed and the undo
// failed too, so the error has to say so.
func TestNetworkSetupReportsAnIncompleteRollback(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failFrom = 2
	err := newNetworkSetup(fake.run).Apply(context.Background(), Settings{HTTP: "127.0.0.1:7890"})
	if err == nil {
		t.Fatal("Apply succeeded although every write was refused")
	}
	if !errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("an undone-nothing rollback was not reported as incomplete: %v", err)
	}
	if !strings.Contains(err.Error(), "could not be put back") {
		t.Errorf("the error does not say what is left behind: %v", err)
	}
}

// TestNetworkSetupRollbackKeepsAChangeMadeDuringTheTakeover pins the reported
// failure: a user edits a service the takeover never reached, and undoing a
// failed write must not overwrite that edit.
func TestNetworkSetupRollbackKeepsAChangeMadeDuringTheTakeover(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 3
	fake.afterWrite = func(n int) {
		if n == 2 {
			fake.state["Ethernet"].bypass = []string{"user.example"}
			fake.calls = nil
		}
	}
	err := newNetworkSetup(fake.run).Apply(context.Background(), Settings{
		HTTP:   "127.0.0.1:7890",
		SOCKS5: "127.0.0.1:7891",
		Bypass: []string{"*.internal"},
	})
	if err == nil {
		t.Fatal("Apply succeeded although the third write failed")
	}
	if !strings.Contains(err.Error(), "previous settings were restored") {
		t.Errorf("a completed rollback was not reported: %v", err)
	}
	if errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("the rollback was reported as incomplete: %v", err)
	}
	if got := strings.Join(fake.state["Ethernet"].bypass, ","); got != "user.example" {
		t.Errorf("the user's bypass list was lost: %v", fake.state["Ethernet"].bypass)
	}
	if writes := fake.writesOf("Ethernet"); len(writes) != 0 {
		t.Errorf("the rollback wrote to a service the takeover never reached:\n%s", strings.Join(writes, "\n"))
	}
	for _, want := range []string{
		"networksetup -setautoproxystate Wi-Fi on",
		"networksetup -setproxyautodiscovery Wi-Fi off",
	} {
		if !containsCall(fake.calls, want) {
			t.Errorf("a field the takeover wrote was not put back: %s\n%s", want, strings.Join(fake.calls, "\n"))
		}
	}
	if containsCall(fake.calls, "networksetup -setproxybypassdomains Wi-Fi corp.local *.internal") {
		t.Errorf("the field whose write failed was put back anyway:\n%s", strings.Join(fake.calls, "\n"))
	}
}

// TestNetworkSetupRollbackRestoresOnlyFieldsItWrote checks that a failure on the
// first address command leaves that proxy alone while the completed fields go
// back in reverse order.
func TestNetworkSetupRollbackRestoresOnlyFieldsItWrote(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 4
	fake.afterWrite = func(n int) {
		if n == 3 {
			fake.calls = nil
		}
	}
	err := rollbackApply(fake, Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891", Bypass: []string{"*.internal"}})
	if err == nil {
		t.Fatal("Apply succeeded although the fourth write failed")
	}
	if errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("the rollback was reported as incomplete: %v", err)
	}
	want := []string{
		"networksetup -setproxybypassdomains Wi-Fi corp.local *.internal",
		"networksetup -setproxyautodiscovery Wi-Fi off",
		"networksetup -setautoproxystate Wi-Fi on",
	}
	assertRollbackWrites(t, fake, want)
	if got := fake.state["Wi-Fi"].web; !got.enabled || got.host != "proxy.corp" || got.port != 8080 {
		t.Errorf("a proxy the takeover never wrote was touched: %+v", got)
	}
	if writes := fake.writesOf("Ethernet"); len(writes) != 0 {
		t.Errorf("an untouched service was written to:\n%s", strings.Join(writes, "\n"))
	}
}

// TestNetworkSetupRollbackRestoresAProxyWhoseSwitchWriteFailed is the
// cross-command case: the address command took effect and the switch command
// did not. The current value still matches the one this program wrote, so the
// address is known to be ours and the whole group can be put back.
func TestNetworkSetupRollbackRestoresAProxyWhoseSwitchWriteFailed(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 5
	fake.afterWrite = func(n int) {
		if n == 4 {
			fake.calls = nil
		}
	}
	err := rollbackApply(fake, Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891", Bypass: []string{"*.internal"}})
	if err == nil {
		t.Fatal("Apply succeeded although the switch write failed")
	}
	if errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("the rollback was reported as incomplete: %v", err)
	}
	want := []string{
		"networksetup -setwebproxy Wi-Fi proxy.corp 8080",
		"networksetup -setwebproxystate Wi-Fi on",
		"networksetup -setproxybypassdomains Wi-Fi corp.local *.internal",
		"networksetup -setproxyautodiscovery Wi-Fi off",
		"networksetup -setautoproxystate Wi-Fi on",
	}
	assertRollbackWrites(t, fake, want)
	if got := fake.state["Wi-Fi"].web; !got.enabled || got.host != "proxy.corp" || got.port != 8080 {
		t.Errorf("the half-written proxy was not put back: %+v", got)
	}
}

// TestNetworkSetupRollbackKeepsAChangedHalfWrittenProxy is the ambiguous case:
// only the address command of one group was known to be ours, and someone
// changed that address before the rollback. The edit stays and the error keeps
// the evidence instead of a blind write of the whole group.
func TestNetworkSetupRollbackKeepsAChangedHalfWrittenProxy(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 5
	fake.afterWrite = func(n int) {
		if n == 4 {
			fake.state["Wi-Fi"].web = proxyValue{enabled: true, host: "user.proxy", port: 1080}
			fake.calls = nil
		}
	}
	err := rollbackApply(fake, Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891", Bypass: []string{"*.internal"}})
	if err == nil {
		t.Fatal("Apply succeeded although the switch write failed")
	}
	if !errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("the ambiguous field was not reported as incomplete: %v", err)
	}
	if !strings.Contains(err.Error(), "Wi-Fi web-proxy") || !strings.Contains(err.Error(), "user.proxy") {
		t.Errorf("the error does not keep the evidence: %v", err)
	}
	if containsCall(fake.calls, "networksetup -setwebproxy Wi-Fi proxy.corp 8080") {
		t.Errorf("a changed proxy was written back anyway:\n%s", strings.Join(fake.calls, "\n"))
	}
	for _, want := range []string{
		"networksetup -setproxybypassdomains Wi-Fi corp.local *.internal",
		"networksetup -setautoproxystate Wi-Fi on",
	} {
		if !containsCall(fake.calls, want) {
			t.Errorf("a field whose ownership was clear was not put back: %s\n%s", want, strings.Join(fake.calls, "\n"))
		}
	}
	if got := fake.state["Wi-Fi"].web; !got.enabled || got.host != "user.proxy" || got.port != 1080 {
		t.Errorf("the user's proxy was replaced: %+v", got)
	}
}

// TestNetworkSetupRollbackReportsAReadItCannotDo checks that a failed read is
// neither treated as ownership nor silently dropped: the record survives so the
// next start can decide what to do with the field.
func TestNetworkSetupRollbackReportsAReadItCannotDo(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 2
	fake.afterWrite = func(n int) {
		if n == 1 {
			fake.failGet = "-getautoproxyurl"
			fake.calls = nil
		}
	}
	path := filepath.Join(t.TempDir(), SnapshotFile)
	c := WithBackend(newNetworkSetup(fake.run), nil, path)
	err := c.Enable(context.Background(), Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"})
	if err == nil {
		t.Fatal("Enable succeeded although the second write failed")
	}
	if !errors.Is(err, ErrRollbackIncomplete) {
		t.Errorf("a field that could not be read was not reported as incomplete: %v", err)
	}
	if !strings.Contains(err.Error(), "read Wi-Fi autoproxy-state") || !strings.Contains(err.Error(), "the getter was refused") {
		t.Errorf("the error does not keep the evidence: %v", err)
	}
	for _, call := range fake.calls[1:] {
		if strings.HasPrefix(call, "networksetup -set") {
			t.Errorf("a field was written back without being checked: %q", call)
		}
	}
	kept, err := loadSnapshot(path)
	if err != nil {
		t.Fatalf("the takeover record was not kept: %v", err)
	}
	if kept.Backend != "networksetup" {
		t.Errorf("the kept record names %q", kept.Backend)
	}
}

// TestNetworkSetupRollbackWritesNothingWhenNothingWasWritten checks the other
// end of the matrix: a failure on the first command has no rollback to do.
func TestNetworkSetupRollbackWritesNothingWhenNothingWasWritten(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.failAt = 1
	err := rollbackApply(fake, Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"})
	if err == nil {
		t.Fatal("Apply succeeded although the first write failed")
	}
	if strings.Contains(err.Error(), "could not be put back") {
		t.Errorf("an empty rollback was reported as incomplete: %v", err)
	}
	failed := "networksetup -setautoproxystate Wi-Fi off"
	if len(fake.calls) == 0 || fake.calls[len(fake.calls)-1] != failed {
		t.Errorf("commands were issued after the failed first write:\n%s", strings.Join(fake.calls, "\n"))
	}
}

func rollbackApply(fake *fakeNetworkSetup, s Settings) error {
	return newNetworkSetup(fake.run).Apply(context.Background(), s)
}

func assertRollbackWrites(t *testing.T, fake *fakeNetworkSetup, want []string) {
	t.Helper()
	var got []string
	for _, call := range fake.calls[1:] {
		if strings.HasPrefix(call, "networksetup -set") {
			got = append(got, call)
		}
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("rollback writes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestNetworkSetupRestoreKeepsWhatTheUserChanged is the ownership rule: a value
// the user edited while the daemon ran is theirs, not ours to overwrite.
func TestNetworkSetupRestoreKeepsWhatTheUserChanged(t *testing.T) {
	fake := newFakeNetworkSetup()
	path := filepath.Join(t.TempDir(), SnapshotFile)
	c := WithBackend(newNetworkSetup(fake.run), nil, path)
	if err := c.Enable(context.Background(), Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}

	// The user moves the SOCKS proxy to another server while the daemon runs.
	fake.state["Wi-Fi"].socks = proxyValue{enabled: true, host: "user.proxy", port: 1080}
	fake.calls = nil
	if err := c.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}

	for _, call := range fake.calls {
		if strings.HasPrefix(call, "networksetup -setsocksfirewallproxy Wi-Fi") {
			t.Errorf("the proxy the user changed was overwritten: %q", call)
		}
	}
	if state := fake.state["Wi-Fi"].socks; state.host != "user.proxy" || state.port != 1080 {
		t.Errorf("the user's socks proxy was replaced: %+v", state)
	}
	if state := fake.state["Wi-Fi"].web; state.host != "proxy.corp" || state.port != 8080 || !state.enabled {
		t.Errorf("a proxy the user did not change was not put back: %+v", state)
	}
}

// TestNetworkSetupRestoreClearsAnAddressThatWasEmpty is the build 68 field
// failure: the three proxies were off with an empty address and port 0 before
// the takeover, and the exit restore only switched them off, leaving the
// loopback address and port behind. The restore writes the empty address
// back through the same setter, then the switch, for every group.
func TestNetworkSetupRestoreClearsAnAddressThatWasEmpty(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.state["Wi-Fi"] = &serviceProxy{bypass: []string{"*.local", "169.254/16"}}
	c := WithBackend(newNetworkSetup(fake.run), nil, "")
	if err := c.Enable(context.Background(), Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	fake.calls = nil
	if err := c.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}

	for _, want := range []string{
		"networksetup -setwebproxy Wi-Fi  0",
		"networksetup -setsecurewebproxy Wi-Fi  0",
		"networksetup -setsocksfirewallproxy Wi-Fi  0",
		"networksetup -setwebproxystate Wi-Fi off",
		"networksetup -setsecurewebproxystate Wi-Fi off",
		"networksetup -setsocksfirewallproxystate Wi-Fi off",
	} {
		if !containsCall(fake.calls, want) {
			t.Errorf("the restore did not write %q:\n%s", want, strings.Join(fake.calls, "\n"))
		}
	}
	state := fake.state["Wi-Fi"]
	for name, proxy := range map[string]proxyValue{"web": state.web, "secure": state.secure, "socks": state.socks} {
		if proxy.enabled || proxy.host != "" || proxy.port != 0 {
			t.Errorf("the %s proxy was not restored to empty: %+v", name, proxy)
		}
	}
	if strings.Join(state.bypass, ",") != "*.local,169.254/16" {
		t.Errorf("the bypass list was not put back: %v", state.bypass)
	}
}

// TestNetworkSetupRestorePutsBackANonEmptyAddress pins the other side: a
// proxy that had an address before the takeover gets that address, port and
// switch back, not the empty clear.
func TestNetworkSetupRestorePutsBackANonEmptyAddress(t *testing.T) {
	fake := newFakeNetworkSetup()
	c := WithBackend(newNetworkSetup(fake.run), nil, "")
	if err := c.Enable(context.Background(), Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	fake.calls = nil
	if err := c.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if !containsCall(fake.calls, "networksetup -setwebproxy Wi-Fi proxy.corp 8080") {
		t.Errorf("the original web address was not written back:\n%s", strings.Join(fake.calls, "\n"))
	}
	if state := fake.state["Wi-Fi"].web; !state.enabled || state.host != "proxy.corp" || state.port != 8080 {
		t.Errorf("the web proxy was not put back: %+v", state)
	}
}

// TestNetworkSetupEnabled checks the answer the controller reports.
func TestNetworkSetupEnabled(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*serviceProxy)
		want   bool
	}{
		{name: "nothing configured", change: func(*serviceProxy) {}, want: false},
		{name: "a manual proxy", change: func(s *serviceProxy) { s.web = proxyValue{enabled: true, host: "proxy.corp", port: 8080} }, want: true},
		{name: "a secure proxy", change: func(s *serviceProxy) { s.secure = proxyValue{enabled: true} }, want: true},
		{name: "a socks proxy", change: func(s *serviceProxy) { s.socks = proxyValue{enabled: true} }, want: true},
		{name: "a configuration script", change: func(s *serviceProxy) { s.pacOn = true }, want: true},
		{name: "automatic discovery", change: func(s *serviceProxy) { s.autoDiscovery = true }, want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newFakeNetworkSetup()
			fake.state["Wi-Fi"] = &serviceProxy{}
			tc.change(fake.state["Ethernet"])
			got, err := newNetworkSetup(fake.run).Enabled(context.Background())
			if err != nil {
				t.Fatalf("Enabled: %v", err)
			}
			if got != tc.want {
				t.Errorf("Enabled = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestNetworkSetupClearTurnsEverySwitchOff checks the fallback used for a
// setting left by a build without a snapshot: the switches go off, nothing else
// is written, and no enabled service is skipped.
func TestNetworkSetupClearTurnsEverySwitchOff(t *testing.T) {
	fake := newFakeNetworkSetup()
	if err := newNetworkSetup(fake.run).Clear(context.Background()); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	for _, service := range []string{"Wi-Fi", "Ethernet"} {
		for _, flag := range []string{"-setwebproxystate", "-setsecurewebproxystate", "-setsocksfirewallproxystate"} {
			if !containsCall(fake.calls, "networksetup "+flag+" "+service+" off") {
				t.Errorf("%s %s was not switched off:\n%s", service, flag, strings.Join(fake.calls, "\n"))
			}
		}
	}
	if state := fake.state["Wi-Fi"]; !state.pacOn {
		t.Error("Clear touched the proxy auto-config script, which never points at a listener")
	}
	if strings.Join(fake.state["Wi-Fi"].bypass, ",") != "corp.local,*.internal" {
		t.Errorf("Clear touched the bypass list: %v", fake.state["Wi-Fi"].bypass)
	}
	for _, call := range fake.calls {
		if strings.Contains(call, "Bridge") {
			t.Errorf("a disabled service was touched: %q", call)
		}
	}
}

// TestNetworkSetupRefusesToReplaceAnAuthenticatedProxy checks the one case this
// backend will not take over: a proxy that asks for a password. The tool reports
// that it does, but never the credential, so a restore could only put the address
// back and would leave the user with a proxy that rejects every request.
func TestNetworkSetupRefusesToReplaceAnAuthenticatedProxy(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.state["Wi-Fi"].webAuth = true
	backend := newNetworkSetup(fake.run)

	_, err := backend.Plan(context.Background(), Settings{HTTP: "127.0.0.1:7890"})
	if err == nil {
		t.Fatal("Plan accepted an authenticated proxy it cannot restore")
	}
	if !strings.Contains(err.Error(), "Wi-Fi") || !strings.Contains(err.Error(), "authenticated") {
		t.Errorf("the error does not name the service and the reason: %v", err)
	}
	for _, call := range fake.calls {
		if strings.HasPrefix(call, "networksetup -set") {
			t.Errorf("the refusal still wrote something: %q", call)
		}
	}

	// Switching that proxy off keeps its address and its credential, so a
	// configuration that does not want an HTTP listener is allowed.
	if _, err := backend.Plan(context.Background(), Settings{SOCKS5: "127.0.0.1:7891"}); err != nil {
		t.Errorf("a takeover that only switches the authenticated proxy off was refused: %v", err)
	}
}

// TestNetworkSetupReportsAMissingService checks the machine with nothing to take
// over: the answer is an error naming the tool, not an empty takeover that looks
// applied.
func TestNetworkSetupReportsAMissingService(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.serviceLines = []string{"An asterisk (*) denotes that a network service is disabled.", "*Wi-Fi"}
	_, err := newNetworkSetup(fake.run).Plan(context.Background(), Settings{HTTP: "127.0.0.1:7890"})
	if err == nil {
		t.Fatal("Plan accepted a machine with no enabled network service")
	}
	if !strings.Contains(err.Error(), "no enabled network service") {
		t.Errorf("the error does not say what was missing: %v", err)
	}
}

// TestNetworkSetupBoundsAWriteThatWaitsForAPerson checks the budget: a tool that
// waits for an answer nobody gives has to end on its own, well before the shell
// that spawned this process decides the core is dead.
func TestNetworkSetupBoundsAWriteThatWaitsForAPerson(t *testing.T) {
	fake := newFakeNetworkSetup()
	fake.block = true
	backend := newNetworkSetup(fake.run)
	backend.budget = 30 * time.Millisecond

	start := time.Now()
	err := backend.Apply(context.Background(), Settings{HTTP: "127.0.0.1:7890"})
	if err == nil {
		t.Fatal("Apply succeeded although the tool never answered")
	}
	if !errors.Is(err, errToolTimedOut) {
		t.Errorf("a write that ran out of its budget reported %v", err)
	}
	if !strings.Contains(err.Error(), "administrator") {
		t.Errorf("the error does not suggest what the wait was for: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("the budget took %s, want it to end the wait", elapsed)
	}
}

// TestNetworkSetupRestoreReadsEveryPartOfTheSetting checks the restore path's
// reading: it has to see the value this program wrote, not one it assumes.
func TestNetworkSetupRestoreReadsEveryPartOfTheSetting(t *testing.T) {
	fake := newFakeNetworkSetup()
	path := filepath.Join(t.TempDir(), SnapshotFile)
	c := WithBackend(newNetworkSetup(fake.run), nil, path)
	if err := c.Enable(context.Background(), Settings{HTTP: "127.0.0.1:7890", SOCKS5: "127.0.0.1:7891"}); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	fake.calls = nil
	if err := c.Release(context.Background()); err != nil {
		t.Fatalf("Release: %v", err)
	}
	for _, flag := range []string{"-getautoproxyurl", "-getproxyautodiscovery", "-getwebproxy", "-getsocksfirewallproxy", "-getproxybypassdomains"} {
		if !containsCall(fake.calls, "networksetup "+flag+" Wi-Fi") {
			t.Errorf("the restore did not read %s before putting it back:\n%s", flag, strings.Join(fake.calls, "\n"))
		}
	}
	// Everything is back, including the script that was on before.
	if state := fake.state["Wi-Fi"]; !state.pacOn || !state.web.enabled || state.web.host != "proxy.corp" {
		t.Errorf("the setting was not put back: %+v", state)
	}
}

// TestProxyValueRoundTrip pins the snapshot spelling: the value a restore parses
// is the value the plan wrote.
func TestProxyValueRoundTrip(t *testing.T) {
	for _, want := range []proxyValue{
		{enabled: true, host: "127.0.0.1", port: 7890},
		{enabled: false, host: "", port: 0},
		{enabled: false, host: "proxy.corp", port: 3128},
	} {
		got, err := splitProxyValue(want.String())
		if err != nil {
			t.Fatalf("splitProxyValue(%q): %v", want.String(), err)
		}
		if got != want {
			t.Errorf("%q parsed back as %+v, want %+v", want.String(), got, want)
		}
	}
	for _, bad := range []string{"", "on", "on|host", "perhaps|host|1", "on|host|port"} {
		if _, err := splitProxyValue(bad); err == nil {
			t.Errorf("splitProxyValue accepted %q", bad)
		}
	}
}

// TestParseBypassReadsEveryShapeTheToolPrints checks the bypass getter's
// answers: one entry per line is what the tool really prints, the empty
// list is a sentence, and a labelled line stays readable. Anything else is
// an error, because reading it as an empty list would record a Before value
// that cannot be restored.
func TestParseBypassReadsEveryShapeTheToolPrints(t *testing.T) {
	cases := []struct {
		name string
		out  string
		want []string
	}{
		{"labelled line", "Bypass Domain(s): corp.local, *.internal\n",
			[]string{"corp.local", "*.internal"}},
		{"empty list sentence", "There aren't any bypass domains set on \"Wi-Fi\".\n", nil},
		{"one unlabelled domain", "example.com\n", []string{"example.com"}},
		{"unlabelled defaults and more",
			"*.local\n169.254/16\nlocalhost\n127.0.0.1\n::1\n*.internal\nexample.com\n",
			[]string{"*.local", "169.254/16", "localhost", "127.0.0.1", "::1", "*.internal", "example.com"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseBypass(tc.out)
			if err != nil {
				t.Fatalf("parseBypass(%q): %v", tc.out, err)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("parseBypass(%q) = %v, want %v", tc.out, got, tc.want)
			}
		})
	}
}

// TestParseBypassRefusesWhatItDoesNotUnderstand checks that an unknown
// answer stops the takeover instead of being read as an empty list.
func TestParseBypassRefusesWhatItDoesNotUnderstand(t *testing.T) {
	for _, out := range []string{
		"",
		"\n\n",
		"The bypass list could not be read.\n",
		"*.local\nsomething went wrong\n",
		"corp.local; rm -rf /\n",
		"exam ple.com\n",
		"169.254/33\n",
		"Bypass Domain(s): \n",
		"Bypass Domain(s): not a domain\n",
		"There aren't any bypass domains.\n",
	} {
		if got, err := parseBypass(out); err == nil {
			t.Errorf("parseBypass(%q) = %v, want an error", out, got)
		}
	}
}
