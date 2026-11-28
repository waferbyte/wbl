package project

import "waferbyte/wbl/compiler-v3/semantic"

// ImportSources exposes the existing project source selection to explicit SDK
// authoring tools. It does not disable authentication or accept an import.
type ImportSources struct {
	Manifest  Manifest
	Directory string
	Root      string
	Provider  semantic.SourceProvider
	Libraries []LockLibrary
}

// OpenImportSources uses exactly the manifest validation, locked/shipped library
// selection and resolver used by BuildProject and VerifyImports. Callers must
// still authenticate every selected byte snapshot before accepting a program.
func OpenImportSources(manifestPath string) (ImportSources, error) {
	m, dir, err := LoadManifest(manifestPath)
	if err != nil {
		return ImportSources{}, err
	}
	rp, err := ValidateManifest(m, dir, "", "")
	if err != nil {
		return ImportSources{}, err
	}
	p, err := newProjectSourceProvider(rp)
	if err != nil {
		return ImportSources{}, err
	}
	return ImportSources{Manifest: m, Directory: dir, Root: rp.RootAbs, Provider: p, Libraries: rp.Lock.Libraries}, nil
}
