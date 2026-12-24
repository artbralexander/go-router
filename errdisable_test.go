package main

import "testing"

// "no shutdown" on the last port that was shut, or removing the last errdisable line, is
// no stop: a stop is logged as a disruption, and here nothing is disrupted.
func TestErrDisableUnitStaysWithoutConfiguration(t *testing.T) {
	saved := errDisabled
	defer func() { errDisabled = saved }()
	errDisabled = newErrDisable(func(string, bool) error { return nil })
	r := &Router{}
	rec := newReconciler(func(_, _ *Config) []*unit { return []*unit{r.errDisableUnit()} })
	shut, open := &Config{Interfaces: []InterfaceConf{{Name: "eth1", Shutdown: true}}}, &Config{Interfaces: []InterfaceConf{{Name: "eth1"}}}
	if _, err := rec.apply(nil, shut); err != nil {
		t.Fatal(err)
	}
	ch, err := rec.apply(shut, open)
	if err != nil || len(ch) != 1 || ch[0].Action != "update" || ch[0].disruptive() {
		t.Errorf("no shutdown: changes %v, err %v", ch, err)
	}
	if ch, err = rec.apply(open, &Config{ErrDisable: &ErrDisableConfig{}}); err != nil || len(ch) != 1 || ch[0].disruptive() {
		t.Errorf("errdisable configured: changes %v, err %v", ch, err)
	}
	if ch, err = rec.apply(&Config{ErrDisable: &ErrDisableConfig{}}, open); err != nil || len(ch) != 1 || ch[0].disruptive() {
		t.Errorf("errdisable removed: changes %v, err %v", ch, err)
	}
}
