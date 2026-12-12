package main

import (
	"fmt"
	"strconv"
	"strings"
)

// flagDef describes one command flag: a switch sets on, any other flag passes its value to set.
type flagDef struct {
	on  *bool
	set func(string) error
}

// flagSet maps flag names, without leading dashes, to their definitions.
type flagSet map[string]flagDef

// parseFlags applies the flags found anywhere in args and returns the positional
// arguments. Flags take one or two dashes, and values may follow as "--name value"
// or "--name=value".
func parseFlags(args []string, flags flagSet) ([]string, error) {
	positional := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if len(arg) < 2 || arg[0] != '-' {
			positional = append(positional, arg)
			continue
		}

		name, value, hasValue := strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
		def, known := flags[name]
		switch {
		case !known || (def.on != nil && hasValue):
			return nil, fmt.Errorf("unknown flag: %s", arg)
		case def.on != nil:
			*def.on = true
			continue
		case !hasValue:
			if i+1 >= len(args) {
				return nil, fmt.Errorf("missing value for --%s", name)
			}
			i++
			value = args[i]
		}
		if err := def.set(value); err != nil {
			return nil, err
		}
	}
	return positional, nil
}

// switchFlag sets target when the flag is present.
func switchFlag(target *bool) flagDef { return flagDef{on: target} }

// valueFlag passes the flag value to set.
func valueFlag(set func(string) error) flagDef { return flagDef{set: set} }

// stringFlag stores the value as given.
func stringFlag(target *string) flagDef {
	return valueFlag(func(v string) error {
		*target = v
		return nil
	})
}

// intFlag stores an integer that must be at least minimum.
func intFlag(target *int, name string, minimum int) flagDef {
	return valueFlag(func(v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < minimum {
			return fmt.Errorf("--%s must be a number >= %d", name, minimum)
		}
		*target = n
		return nil
	})
}

// formatFlag stores an output format that must be one of allowed.
func formatFlag(target *string, allowed ...string) flagDef {
	return valueFlag(func(v string) error {
		format, err := normalizeFormat(v, allowed...)
		if err != nil {
			return err
		}
		*target = format
		return nil
	})
}

// inputFlag stores the --input source, which may be given only once.
func inputFlag(target *string) flagDef {
	return valueFlag(func(v string) error {
		if *target != "" {
			return fmt.Errorf("--input specified multiple times")
		}
		*target = strings.TrimSpace(v)
		if *target == "" {
			return fmt.Errorf("--input value cannot be empty")
		}
		return nil
	})
}

// fieldsFlag stores a --fields column list validated against allowed.
func fieldsFlag(target *[]string, allowed []string) flagDef {
	return valueFlag(func(v string) error {
		fields, err := parseFieldsFlag(v, allowed)
		if err != nil {
			return err
		}
		*target = fields
		return nil
	})
}

// facetsFlag appends comma-separated facets; the flag may be repeated.
func facetsFlag(target *[]string) flagDef {
	return valueFlag(func(v string) error {
		parsed := splitFacetsFlag(v)
		if len(parsed) == 0 {
			return fmt.Errorf("--facets value cannot be empty")
		}
		*target = append(*target, parsed...)
		return nil
	})
}
