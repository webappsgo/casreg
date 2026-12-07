package app

import "testing"

func TestHelpAndVersionSkipPrivilegePreparation(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want bool
	}{
		{name: "top-level help", args: []string{"--help"}, want: true},
		{name: "maintenance command help", args: []string{"--maintenance", "help"}, want: true},
		{name: "maintenance action help", args: []string{"--maintenance", "backup", "--help"}, want: true},
		{name: "service help command", args: []string{"service", "help"}, want: true},
		{name: "version", args: []string{"--version"}, want: true},
		{name: "disabled help flag", args: []string{"--maintenance", "backup", "--help=false"}},
		{name: "normal maintenance command", args: []string{"--maintenance", "backup"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isHelpOrVersionRequest(test.args); got != test.want {
				t.Fatalf("isHelpOrVersionRequest(%q) = %t, want %t", test.args, got, test.want)
			}
			if test.want {
				startedElevated, err := PrepareCommandPrivileges(test.args)
				if err != nil || startedElevated {
					t.Fatalf("PrepareCommandPrivileges(%q) = %t, %v; want false, nil", test.args, startedElevated, err)
				}
			}
		})
	}
}
