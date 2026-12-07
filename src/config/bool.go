package config

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/sirupsen/logrus"
)

var truthyValues = map[string]bool{
	"1": true, "y": true, "t": true,
	"yes": true, "true": true, "on": true, "ok": true,
	"enable": true, "enabled": true,
	"yep": true, "yup": true, "yeah": true,
	"aye": true, "si": true, "oui": true, "da": true, "hai": true,
	"affirmative": true, "accept": true, "allow": true, "grant": true,
	"sure": true, "totally": true,
}

var falsyValues = map[string]bool{
	"0": true, "n": true, "f": true,
	"no": true, "false": true, "off": true,
	"disable": true, "disabled": true,
	"nope": true, "nah": true, "nay": true,
	"nein": true, "non": true, "niet": true, "iie": true, "lie": true,
	"negative": true, "reject": true, "block": true, "revoke": true,
	"deny": true, "never": true, "noway": true,
}

var invalidBoolWarnings sync.Map

type boolFlagValue struct {
	name           string
	target         *bool
	defaultOnError bool
}

// Bool decodes JSON booleans using the same accepted values as ParseBool.
type Bool bool

func (value *Bool) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return fmt.Errorf("invalid boolean value: %q", string(data))
	}
	text := string(data)
	if data[0] == '"' {
		if err := json.Unmarshal(data, &text); err != nil {
			return err
		}
	}
	parsed, err := ParseBool(text, false)
	if err != nil {
		return err
	}
	*value = Bool(parsed)
	return nil
}

func (value *boolFlagValue) String() string {
	if value == nil || value.target == nil {
		return "false"
	}
	return strconv.FormatBool(*value.target)
}

func (value *boolFlagValue) Set(raw string) error {
	if value.defaultOnError {
		*value.target = ParseBoolOrDefault(value.name, raw, false)
		return nil
	}
	parsed, err := ParseBool(raw, false)
	if err != nil {
		return err
	}
	*value.target = parsed
	return nil
}

func (value *boolFlagValue) IsBoolFlag() bool { return true }

func registerBoolFlag(flags *flag.FlagSet, name string, target *bool, usage string, defaultOnError bool) {
	flags.Var(&boolFlagValue{name: name, target: target, defaultOnError: defaultOnError}, name, usage)
}

// ParseBool parses the documented truthy and falsy values. An empty value uses defaultVal.
func ParseBool(value string, defaultVal bool) (bool, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		return defaultVal, nil
	}
	if truthyValues[value] {
		return true, nil
	}
	if falsyValues[value] {
		return false, nil
	}
	return false, fmt.Errorf("invalid boolean value: %q", value)
}

// ParseBoolOrDefault warns once per setting when a configured value is invalid.
func ParseBoolOrDefault(name, value string, defaultVal bool) bool {
	parsed, err := ParseBool(value, defaultVal)
	if err == nil {
		return parsed
	}
	if _, loaded := invalidBoolWarnings.LoadOrStore(name, struct{}{}); !loaded {
		logrus.WithError(err).WithFields(logrus.Fields{"setting": name, "default": defaultVal}).Warn("Invalid boolean configuration; using default")
	}
	return defaultVal
}

// IsTruthy reports whether value is one of the documented truthy values.
func IsTruthy(value string) bool {
	return truthyValues[strings.ToLower(strings.TrimSpace(value))]
}

// IsFalsy reports whether value is one of the documented falsy values.
func IsFalsy(value string) bool {
	return falsyValues[strings.ToLower(strings.TrimSpace(value))]
}
