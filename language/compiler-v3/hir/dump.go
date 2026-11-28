package hir

import "encoding/json"

func DumpJSON(program *Program) ([]byte, error) {
	return json.MarshalIndent(program, "", "  ")
}
