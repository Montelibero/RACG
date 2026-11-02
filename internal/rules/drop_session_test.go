package rules

import "testing"

func TestDropSessionRemovesOnlyThatSession(t *testing.T) {
	e := NewEngine()
	e.AddSession("s1", Rule{ID: "r1", OpType: "cmd.run", Cmd: &CmdRule{ArgvPrefix: []string{"echo"}}})
	e.AddSession("s2", Rule{ID: "r2", OpType: "cmd.run", Cmd: &CmdRule{ArgvPrefix: []string{"date"}}})

	e.DropSession("s1")
	snapshot := e.SessionRulesSnapshot()
	if _, ok := snapshot["s1"]; ok {
		t.Fatalf("s1 rules survived: %+v", snapshot)
	}
	if len(snapshot["s2"]) != 1 {
		t.Fatalf("s2 rules were dropped: %+v", snapshot)
	}
}
