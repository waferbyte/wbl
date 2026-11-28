package importmaint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"syscall"

	"waferbyte/wbl/compiler-v3/project"
)

type Result struct {
	Status       string `json:"status"`
	PlanID       string `json:"planID,omitempty"`
	ChangedFiles int    `json:"changedFiles"`
	Journal      string `json:"journal,omitempty"`
}
type operation struct {
	Change Change   `json:"change"`
	Stage  string   `json:"stage"`
	Before Identity `json:"before"`
	After  Identity `json:"after"`
}
type journal struct {
	Schema     string      `json:"schema"`
	ID         string      `json:"id"`
	State      string      `json:"state"`
	Plan       Plan        `json:"plan"`
	Operations []operation `json:"operations"`
	RootDevice uint64      `json:"rootDevice"`
	RootInode  uint64      `json:"rootInode"`
}
type stageReceipt struct {
	Schema      string   `json:"schema"`
	Transaction string   `json:"transaction"`
	PlanID      string   `json:"planID"`
	Index       int      `json:"index"`
	Stage       string   `json:"stage"`
	SHA256      string   `json:"sha256"`
	Identity    Identity `json:"identity"`
}

func decodeMetadata(raw []byte, target any) error {
	if err := uniqueJSON(raw); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(target)
}
func receiptIdentity(raw []byte, j journal, index int) (Identity, error) {
	var r stageReceipt
	if err := decodeMetadata(raw, &r); err != nil {
		return Identity{}, err
	}
	op := j.Operations[index]
	if r.Schema != "wbl-import-stage-receipt-v1" || r.Transaction != j.ID || r.PlanID != j.Plan.ID || r.Index != index || r.Stage != op.Stage || r.SHA256 != op.Change.AfterSHA256 || r.Identity.Device != j.RootDevice || r.Identity.Inode == 0 || r.Identity.Mode != op.Before.Mode || r.Identity.UID != op.Before.UID || r.Identity.GID != op.Before.GID || r.Identity.Links != 1 || r.Identity.XattrBytes != 0 {
		return Identity{}, problem("E-IMPORT-RECOVERY", op.Change.Path, "invalid stage creation receipt")
	}
	return r.Identity, nil
}
func validateJournalMetadata(raw []byte, j journal, pending bool) error {
	var saved journal
	if err := decodeMetadata(raw, &saved); err != nil {
		return err
	}
	if saved.Schema != j.Schema || saved.ID != j.ID || saved.Plan.ID != j.Plan.ID || saved.Plan.ID != digest(saved.Plan) || saved.RootDevice != j.RootDevice || saved.RootInode != j.RootInode || (!pending && saved.State != j.State) || len(saved.Operations) != len(j.Operations) {
		return problem("E-IMPORT-RECOVERY", j.Plan.Directory, "journal metadata changed unexpectedly")
	}
	if saved.State != "staging" && saved.State != "prepared" && saved.State != "committed" && saved.State != "rolledback" {
		return problem("E-IMPORT-RECOVERY", j.Plan.Directory, "unknown pending journal state")
	}
	for i, op := range saved.Operations {
		if !reflect.DeepEqual(op.Change, j.Operations[i].Change) || op.Stage != j.Operations[i].Stage || op.Before != j.Operations[i].Before {
			return problem("E-IMPORT-RECOVERY", j.Plan.Directory, "journal operation metadata changed")
		}
	}
	return nil
}

func (e Engine) persistJournal(fd int, j journal) error {
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err = writeAt(fd, "journal.next", raw, 0600); err != nil {
		return err
	}
	if err = e.point("journal-next-linked:"+j.State, -1); err != nil {
		return err
	}
	old, id, readErr := readAt(fd, "journal.json")
	if os.IsNotExist(readErr) {
		if err = renameNoReplace(fd, "journal.next", "journal.json"); err != nil {
			return err
		}
	} else {
		if readErr != nil {
			return readErr
		}
		if err = validateJournalMetadata(old, j, true); err != nil {
			return err
		}
		if err = exchange(fd, "journal.next", "journal.json"); err != nil {
			return err
		}
		displaced, di, er := readAt(fd, "journal.next")
		if er != nil {
			return er
		}
		if hash(displaced) != hash(old) || !sameAfterRename(di, id) {
			return problem("E-IMPORT-RECOVERY", j.Plan.Directory, "concurrent journal replacement retained in journal.next")
		}
		if err = syscall.Unlinkat(fd, "journal.next"); err != nil {
			return err
		}
	}
	return syncFD(fd)
}
func (e Engine) point(name string, index int) error {
	if e.hook != nil {
		return e.hook(name, index)
	}
	return nil
}
func sourceBytes(raw []byte, c Change) ([]byte, error) {
	if hash(raw) != c.BeforeSHA256 {
		return nil, problem("E-IMPORT-CONCURRENT", c.Path, "source no longer matches reviewed plan")
	}
	out := append([]byte(nil), raw...)
	for i := len(c.Replacements) - 1; i >= 0; i-- {
		r := c.Replacements[i]
		if r.Offset < 0 || r.End > len(out) || r.End-r.Offset != 64 || string(out[r.Offset:r.End]) != r.Before || len(r.After) != 64 {
			return nil, problem("E-IMPORT-PLAN", c.Path, "invalid hash-only replacement")
		}
		if _, err := hex.DecodeString(r.After); err != nil {
			return nil, err
		}
		copy(out[r.Offset:r.End], r.After)
	}
	if hash(out) != c.AfterSHA256 {
		return nil, problem("E-IMPORT-PLAN", c.Path, "replacement bytes do not match reviewed hash")
	}
	return out, nil
}

// Apply replans and validates every original before staging. Each exchange is
// atomic, but the multi-file transaction is recoverable, not globally atomic.
// A journal is durable before the first exchange; displaced bytes are retained.
func (e Engine) Apply(ctx context.Context, manifest string, plan Plan, accept map[string]string) (result Result, err error) {
	current, err := e.Plan(ctx, manifest, accept)
	if err != nil {
		return Result{}, err
	}
	if plan.ID != digest(plan) || current.ID != plan.ID {
		if plan.ID == digest(plan) && approvedPostState(plan, current) {
			return Result{Status: "ALREADY_APPLIED", PlanID: plan.ID}, nil
		}
		return Result{}, problem("E-IMPORT-STALE-PLAN", manifest, "reviewed plan no longer matches current sources, identities or external acceptance; plan again")
	}
	if current.Blocked {
		return Result{}, problem("E-IMPORT-EXTERNAL", manifest, "changed external dependencies need exact digest-specific acceptance in both plan and apply")
	}
	if len(plan.Changes) == 0 {
		return Result{Status: "ALREADY_SYNCHRONIZED", PlanID: plan.ID}, nil
	}
	root, err := openDirectory(plan.Directory)
	if err != nil {
		return Result{}, err
	}
	defer syscall.Close(root)
	if err = syscall.Mkdirat(root, journalName, 0700); err != nil {
		code := "E-IMPORT-PERMISSION"
		if err == syscall.EEXIST {
			code = "E-IMPORT-RECOVERY"
		}
		return Result{}, problem(code, plan.Directory, "cannot acquire transaction directory; inspect permissions or an existing transaction: "+err.Error())
	}
	if err = syncFD(root); err != nil {
		return Result{}, err
	}
	jf, err := openDirectory(filepath.Join(plan.Directory, journalName))
	if err != nil {
		return Result{}, err
	}
	defer syscall.Close(jf)
	if err = syscall.Flock(jf, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return Result{}, problem("E-IMPORT-BUSY", plan.Directory, "transaction is active")
	}
	if err = dirSame(jf, filepath.Join(plan.Directory, journalName)); err != nil {
		return Result{}, err
	}
	var rootStat syscall.Stat_t
	if err = syscall.Fstat(root, &rootStat); err != nil {
		return Result{}, err
	}
	random := make([]byte, 16)
	if _, err = rand.Read(random); err != nil {
		return Result{}, err
	}
	j := journal{Schema: "wbl-import-transaction-v1", ID: hex.EncodeToString(random), State: "staging", Plan: plan, RootDevice: uint64(rootStat.Dev), RootInode: rootStat.Ino}
	snapshots := map[string]Snapshot{}
	for _, s := range plan.Sources {
		snapshots[s.Path] = s
	}
	for i, c := range plan.Changes {
		j.Operations = append(j.Operations, operation{Change: c, Stage: ".wbl-imports-" + j.ID + "-" + strconv.Itoa(i) + ".stage", Before: snapshots[c.Path].Identity})
	}
	committed := false
	defer func() {
		if err != nil && !committed {
			_ = syscall.Flock(jf, syscall.LOCK_UN)
			_, recovery := e.recover(plan.Project)
			if recovery != nil {
				err = problem("E-IMPORT-RECOVERY", plan.Directory, err.Error()+"; recovery requires attention: "+recovery.Error())
			}
		}
	}()
	if err = e.persistJournal(jf, j); err != nil {
		return Result{}, err
	}
	if err = e.point("journal-created", -1); err != nil {
		return Result{}, err
	}
	// Capability preflight changes only private empty probe files.
	if err = writeAt(jf, "exchange-probe-a", nil, 0600); err != nil {
		return Result{}, err
	}
	if err = writeAt(jf, "exchange-probe-b", nil, 0600); err != nil {
		return Result{}, err
	}
	if err = exchange(jf, "exchange-probe-a", "exchange-probe-b"); err != nil {
		return Result{}, problem("E-IMPORT-FILESYSTEM", plan.Directory, "atomic exchange unsupported; no source was modified: "+err.Error())
	}
	for _, n := range []string{"exchange-probe-a", "exchange-probe-b"} {
		if err = syscall.Unlinkat(jf, n); err != nil {
			return Result{}, err
		}
	}
	for i := range j.Operations {
		if err = ctx.Err(); err != nil {
			return Result{}, err
		}
		op := &j.Operations[i]
		var before []byte
		var id Identity
		before, id, err = safeRead(op.Change.Path)
		if err != nil {
			return Result{}, err
		}
		if id != op.Before {
			return Result{}, problem("E-IMPORT-CONCURRENT", op.Change.Path, "source identity changed before staging")
		}
		var after []byte
		after, err = sourceBytes(before, op.Change)
		if err != nil {
			return Result{}, err
		}
		if err = writeAt(jf, strconv.Itoa(i)+".before", before, 0600); err != nil {
			return Result{}, err
		}
		var fd int
		var name string
		fd, name, err = parent(op.Change.Path)
		if err != nil {
			return Result{}, err
		}
		_ = name
		var st syscall.Stat_t
		err = syscall.Fstat(fd, &st)
		if err == nil && uint64(st.Dev) != j.RootDevice {
			err = problem("E-IMPORT-FILESYSTEM", op.Change.Path, "cross-filesystem sources are not supported by this transaction profile")
		}
		var candidate *os.File
		if err == nil {
			candidate, op.After, err = anonymousFile(fd, after, op.Before.Mode, int(op.Before.GID))
		}
		if err == nil && (op.After.Mode != op.Before.Mode || op.After.UID != op.Before.UID || op.After.GID != op.Before.GID || op.After.Links != 1 || op.After.XattrBytes != 0) {
			err = problem("E-IMPORT-OWNERSHIP", op.Change.Path, "staging cannot preserve supported source ownership/mode without extended attributes")
		}
		if err == nil {
			receipt := stageReceipt{Schema: "wbl-import-stage-receipt-v1", Transaction: j.ID, PlanID: j.Plan.ID, Index: i, Stage: op.Stage, SHA256: op.Change.AfterSHA256, Identity: op.After}
			data, _ := json.Marshal(receipt)
			err = writeAt(jf, strconv.Itoa(i)+".stage.json", data, 0600)
		}
		if err == nil {
			err = e.point("before-stage-link", i)
		}
		if err == nil {
			err = linkAnonymous(int(candidate.Fd()), fd, op.Stage)
		}
		if candidate != nil {
			candidate.Close()
		}
		if err == nil {
			err = syncFD(fd)
		}
		syscall.Close(fd)
		if err != nil {
			return Result{}, err
		}
		if err = e.point("staged", i); err != nil {
			return Result{}, err
		}
	}
	j.State = "prepared"
	if err = e.persistJournal(jf, j); err != nil {
		return Result{}, err
	}
	if err = e.point("prepared", -1); err != nil {
		return Result{}, err
	}
	// Recheck the entire selected graph and manifest after staging and before any
	// source modification, including unchanged leaves and external snapshots.
	var recheck Plan
	recheck, err = e.plan(ctx, manifest, accept, true)
	if err != nil {
		return Result{}, err
	}
	if recheck.ID != plan.ID {
		return Result{}, problem("E-IMPORT-CONCURRENT", manifest, "source graph changed while staging")
	}
	for i, op := range j.Operations {
		if err = ctx.Err(); err != nil {
			return Result{}, err
		}
		if err = e.point("before-exchange", i); err != nil {
			return Result{}, err
		}
		var fd int
		var name string
		fd, name, err = parent(op.Change.Path)
		if err != nil {
			return Result{}, err
		}
		var raw []byte
		var id Identity
		raw, id, err = readAt(fd, name)
		if err == nil && (hash(raw) != op.Change.BeforeSHA256 || id != op.Before) {
			err = problem("E-IMPORT-CONCURRENT", op.Change.Path, "source changed immediately before commit")
		}
		if err == nil {
			err = dirSame(fd, filepath.Dir(op.Change.Path))
		}
		if err == nil {
			err = e.point("checked-before-exchange", i)
		}
		if err == nil {
			err = exchange(fd, name, op.Stage)
		}
		if err == nil {
			displaced, di, readErr := readAt(fd, op.Stage)
			if readErr != nil || hash(displaced) != op.Change.BeforeSHA256 || !sameAfterRename(di, op.Before) {
				// A writer in the last check/exchange window is not overwritten/unlinked.
				// Return its displaced object immediately when our new file is unchanged.
				now, ni, ne := readAt(fd, name)
				if ne == nil && hash(now) == op.Change.AfterSHA256 && sameAfterRename(ni, op.After) {
					_ = exchange(fd, name, op.Stage)
					_ = syncFD(fd)
				}
				err = problem("E-IMPORT-CONCURRENT", op.Change.Path, "concurrent source replacement detected at exchange; displaced data retained; inspect recovery if reported")
			}
		}
		if err == nil {
			err = syncFD(fd)
		}
		syscall.Close(fd)
		if err != nil {
			return Result{}, err
		}
		if err = e.point("exchanged", i); err != nil {
			return Result{}, err
		}
	}
	if err = e.point("before-verify", -1); err != nil {
		return Result{}, err
	}
	// Reopening the project invokes the unchanged strict disk import verifier.
	if _, err = project.VerifyImports(manifest); err != nil {
		return Result{}, err
	}
	if err = verifyAfter(plan, j.Operations); err != nil {
		return Result{}, err
	}
	j.State = "committed"
	if err = e.persistJournal(jf, j); err != nil {
		return Result{}, err
	}
	committed = true
	if err = e.point("committed", -1); err != nil {
		return Result{}, problem("E-IMPORT-RECOVERY", plan.Directory, "commit is durable; run recover to finish cleanup: "+err.Error())
	}
	if err = cleanupJournal(root, jf, j); err != nil {
		return Result{}, problem("E-IMPORT-RECOVERY", plan.Directory, "verified commit is durable; cleanup requires recover: "+err.Error())
	}
	return Result{Status: "APPLIED_AND_VERIFIED", PlanID: plan.ID, ChangedFiles: len(plan.Changes)}, nil
}

// Idempotent replay is a read-only success only when the entire strict current
// graph equals the exact approved post-state. Unchanged dependencies retain
// their original identities; changed files may have their expected new inodes.
// Any operation that would write still requires the full original plan ID.
func approvedPostState(before, current Plan) bool {
	if before.Blocked || current.Blocked || !before.ProposedImportsVerified || !current.ProposedImportsVerified || len(before.Changes) == 0 || len(current.Changes) != 0 || before.Project != current.Project || before.Directory != current.Directory || before.ManifestSHA256 != current.ManifestSHA256 || before.ManifestIdentity != current.ManifestIdentity || !reflect.DeepEqual(before.AcceptExternal, current.AcceptExternal) || len(before.Sources) != len(current.Sources) {
		return false
	}
	changed := map[string]Change{}
	for _, c := range before.Changes {
		changed[c.Path] = c
	}
	for i, s := range before.Sources {
		n := current.Sources[i]
		if n.Path != s.Path || n.Owned != s.Owned || n.Bytes != s.Bytes {
			return false
		}
		if c, ok := changed[s.Path]; ok {
			a, b := s.Identity, n.Identity
			if n.SHA256 != c.AfterSHA256 || a.Device != b.Device || a.Mode != b.Mode || a.UID != b.UID || a.GID != b.GID || a.Links != b.Links || a.XattrBytes != b.XattrBytes {
				return false
			}
		} else if n != s {
			return false
		}
	}
	return true
}

func verifyAfter(plan Plan, operations []operation) error {
	changes := map[string]Change{}
	identities := map[string]Identity{}
	for _, op := range operations {
		identities[op.Change.Path] = op.After
	}
	for _, c := range plan.Changes {
		changes[c.Path] = c
	}
	for _, s := range plan.Sources {
		if immutable(s.Path) {
			continue
		}
		raw, id, err := safeRead(s.Path)
		if err != nil {
			return err
		}
		expected := s.SHA256
		if c, ok := changes[s.Path]; ok {
			expected = c.AfterSHA256
			if !sameAfterRename(id, identities[s.Path]) {
				return problem("E-IMPORT-CONCURRENT", s.Path, "committed source identity changed")
			}
		} else if id != s.Identity {
			return problem("E-IMPORT-CONCURRENT", s.Path, "unchanged source identity changed during commit")
		}
		if hash(raw) != expected {
			return problem("E-IMPORT-CONCURRENT", s.Path, "selected source bytes changed during commit")
		}
	}
	raw, id, err := safeRead(plan.Project)
	if err != nil {
		return err
	}
	if hash(raw) != plan.ManifestSHA256 || id != plan.ManifestIdentity {
		return problem("E-IMPORT-CONCURRENT", plan.Project, "manifest changed during commit")
	}
	return nil
}

func (e Engine) Recover(manifest string) (Result, error) {
	r, err := e.recover(manifest)
	if err != nil {
		if _, ok := err.(*Error); !ok {
			err = problem("E-IMPORT-RECOVERY", manifest, err.Error())
		}
	}
	return r, err
}
func (e Engine) recover(manifest string) (Result, error) {
	manifest, err := filepath.Abs(manifest)
	if err != nil {
		return Result{}, err
	}
	manifest = filepath.Clean(manifest)
	dir := filepath.Dir(manifest)
	root, err := openDirectory(dir)
	if err != nil {
		return Result{}, err
	}
	defer syscall.Close(root)
	journalPath := filepath.Join(dir, journalName)
	if _, err = os.Lstat(journalPath); os.IsNotExist(err) {
		return Result{Status: "NO_TRANSACTION"}, nil
	} else if err != nil {
		return Result{}, err
	}
	jf, err := openDirectory(journalPath)
	if err != nil {
		return Result{}, err
	}
	defer syscall.Close(jf)
	if err = syscall.Flock(jf, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return Result{}, problem("E-IMPORT-BUSY", journalPath, "another apply/recover process is active")
	}
	if err = dirSame(jf, journalPath); err != nil {
		return Result{}, err
	}
	var st, rs syscall.Stat_t
	if err = syscall.Fstat(jf, &st); err != nil {
		return Result{}, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "transaction directory ownership/permissions do not match")
	}
	if err = syscall.Fstat(root, &rs); err != nil {
		return Result{}, err
	}
	raw, _, err := readAt(jf, "journal.json")
	if os.IsNotExist(err) {
		names, er := journalEntries(journalPath)
		if er != nil {
			return Result{}, er
		}
		for _, n := range names {
			if n != "journal.next" {
				return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "journal missing with unexpected material; nothing removed")
			}
			pending, _, readErr := readAt(jf, n)
			if readErr != nil {
				return Result{}, readErr
			}
			var initial journal
			if er = decodeMetadata(pending, &initial); er != nil {
				return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "unrecognized pending preparation retained: "+er.Error())
			}
			if initial.Schema != "wbl-import-transaction-v1" || initial.State != "staging" || initial.Plan.ID != digest(initial.Plan) || initial.Plan.Project != manifest || initial.Plan.Directory != dir || initial.RootDevice != uint64(rs.Dev) || initial.RootInode != rs.Ino {
				return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "pending preparation does not match this project")
			}
			if er = syscall.Unlinkat(jf, n); er != nil {
				return Result{}, er
			}
		}
		if err = removeEmptyJournal(root, jf); err != nil {
			return Result{}, err
		}
		return Result{Status: "ABORTED_BEFORE_PREPARATION"}, nil
	}
	if err != nil {
		return Result{}, err
	}
	if err = uniqueJSON(raw); err != nil {
		return Result{}, err
	}
	var j journal
	if err = decodeMetadata(raw, &j); err != nil {
		return Result{}, err
	}
	if j.Schema != "wbl-import-transaction-v1" || j.Plan.ID != digest(j.Plan) || j.Plan.Project != manifest || j.Plan.Directory != dir || j.RootDevice != uint64(rs.Dev) || j.RootInode != rs.Ino || len(j.ID) != 32 {
		return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "journal identity does not match this project")
	}
	if _, err = hex.DecodeString(j.ID); err != nil {
		return Result{}, err
	}
	if j.Plan.Schema != "wbl-import-plan-v1" || j.Plan.Blocked || !j.Plan.ProposedImportsVerified || len(j.Operations) != len(j.Plan.Changes) {
		return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "journal does not describe an authorized complete plan")
	}
	sources := map[string]Snapshot{}
	for _, s := range j.Plan.Sources {
		sources[s.Path] = s
	}
	for i, op := range j.Operations {
		s := sources[op.Change.Path]
		if !within(dir, op.Change.Path) || !s.Owned || op.Before != s.Identity || op.Change.BeforeSHA256 != s.SHA256 || !reflect.DeepEqual(op.Change, j.Plan.Changes[i]) || op.Stage != ".wbl-imports-"+j.ID+"-"+strconv.Itoa(i)+".stage" {
			return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "invalid journal operation boundary")
		}
	}
	// journal.next was never the durable state. It may be partial after a
	// process/power interruption; the validated journal.json remains authority.
	if pending, id, er := readAt(jf, "journal.next"); er == nil {
		if id.UID != uint32(os.Geteuid()) || id.Links != 1 {
			return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "unexpected pending journal ownership")
		}
		if er = validateJournalMetadata(pending, j, true); er != nil {
			return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "unrecognized pending journal retained: "+er.Error())
		}
		if er = syscall.Unlinkat(jf, "journal.next"); er != nil {
			return Result{}, er
		}
		if er = syncFD(jf); er != nil {
			return Result{}, er
		}
	} else if !os.IsNotExist(er) {
		return Result{}, er
	}
	if j.State == "staging" {
		for i := range j.Operations {
			data, _, er := readAt(jf, strconv.Itoa(i)+".stage.json")
			if os.IsNotExist(er) {
				continue
			}
			if er != nil {
				return Result{}, er
			}
			j.Operations[i].After, er = receiptIdentity(data, j, i)
			if er != nil {
				return Result{}, er
			}
		}
	}
	switch j.State {
	case "prepared":
		// Validate all sources before the first rollback. Conflicts retain every
		// journal/stage/backup and never overwrite an unrecognized editor change.
		for _, op := range j.Operations {
			fd, _, er := parent(op.Change.Path)
			if er != nil {
				return Result{}, er
			}
			stage, si, se := readAt(fd, op.Stage)
			syscall.Close(fd)
			if se == nil && hash(stage) == op.Change.AfterSHA256 && sameAfterRename(si, op.After) {
				continue
			} // unexchanged or already rolled back; leave any independent edit alone
			current, ci, er := safeRead(op.Change.Path)
			if er != nil {
				return Result{}, er
			}
			if hash(current) == op.Change.AfterSHA256 && sameAfterRename(ci, op.After) && se == nil && hash(stage) == op.Change.BeforeSHA256 && sameAfterRename(si, op.Before) {
				continue
			}
			if hash(current) == op.Change.BeforeSHA256 && sameAfterRename(ci, op.Before) && (os.IsNotExist(se) || se == nil && hash(stage) == op.Change.AfterSHA256 && sameAfterRename(si, op.After)) {
				continue
			}
			return Result{}, problem("E-IMPORT-RECOVERY", op.Change.Path, "source/stage changed outside the transaction; preserve and review journal backups; no rollback overwrite performed")
		}
		for i := len(j.Operations) - 1; i >= 0; i-- {
			op := j.Operations[i]
			fd, name, er := parent(op.Change.Path)
			if er != nil {
				return Result{}, er
			}
			stage, si, se := readAt(fd, op.Stage)
			if se == nil && hash(stage) == op.Change.AfterSHA256 && sameAfterRename(si, op.After) {
				syscall.Close(fd)
				continue
			}
			current, ci, er := readAt(fd, name)
			if er == nil && hash(current) == op.Change.AfterSHA256 && sameAfterRename(ci, op.After) {
				er = exchange(fd, name, op.Stage)
				if er == nil {
					er = syncFD(fd)
				}
			}
			syscall.Close(fd)
			if er != nil {
				return Result{}, er
			}
			if er = e.point("rolled-back", i); er != nil {
				return Result{}, er
			}
		}
		j.State = "rolledback"
		if err = e.persistJournal(jf, j); err != nil {
			return Result{}, err
		}
	case "staging", "committed", "rolledback":
	default:
		return Result{}, problem("E-IMPORT-RECOVERY", journalPath, "unknown journal state")
	}
	if err = cleanupJournal(root, jf, j); err != nil {
		return Result{}, err
	}
	status := "ROLLED_BACK"
	if j.State == "committed" {
		status = "COMMITTED_CLEANUP_FINISHED"
	}
	return Result{Status: status, PlanID: j.Plan.ID, ChangedFiles: len(j.Operations)}, nil
}
func journalEntries(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}
func cleanupJournal(root, jf int, j journal) error {
	path := filepath.Join(j.Plan.Directory, journalName)
	known := map[string]bool{"journal.json": true, "journal.next": true, "exchange-probe-a": true, "exchange-probe-b": true}
	backups := map[string]int{}
	receipts := map[string]int{}
	for i := range j.Operations {
		known[strconv.Itoa(i)+".before"] = true
		known[strconv.Itoa(i)+".stage.json"] = true
		backups[strconv.Itoa(i)+".before"] = i
		receipts[strconv.Itoa(i)+".stage.json"] = i
	}
	names, err := journalEntries(path)
	if err != nil {
		return err
	}
	for _, n := range names {
		if !known[n] {
			return problem("E-IMPORT-RECOVERY", path, "unexpected transaction material retained: "+n)
		}
		data, id, er := readAt(jf, n)
		if er != nil {
			return er
		}
		if id.UID != uint32(os.Geteuid()) || id.Links != 1 {
			return problem("E-IMPORT-RECOVERY", path, "unexpected journal file ownership")
		}
		switch n {
		case "journal.json":
			er = validateJournalMetadata(data, j, false)
		case "journal.next":
			er = validateJournalMetadata(data, j, true)
		case "exchange-probe-a", "exchange-probe-b":
			if len(data) != 0 {
				er = fmt.Errorf("modified exchange probe retained")
			}
		default:
			if i, ok := backups[n]; ok {
				if hash(data) != j.Operations[i].Change.BeforeSHA256 {
					er = fmt.Errorf("modified original backup retained")
				}
			} else if i, ok := receipts[n]; ok {
				var id Identity
				id, er = receiptIdentity(data, j, i)
				if er == nil && !sameAfterRename(id, j.Operations[i].After) {
					er = fmt.Errorf("stage creation identity changed")
				}
			} else {
				er = fmt.Errorf("unrecognized journal material retained")
			}
		}
		if er != nil {
			return problem("E-IMPORT-RECOVERY", path, er.Error())
		}
	}
	for _, op := range j.Operations {
		fd, _, er := parent(op.Change.Path)
		if er != nil {
			return er
		}
		raw, id, readErr := readAt(fd, op.Stage)
		if readErr == nil {
			if id.UID != uint32(os.Geteuid()) || id.Links != 1 {
				syscall.Close(fd)
				return problem("E-IMPORT-RECOVERY", op.Change.Path, "unexpected stage ownership")
			}
			matchesAfter := hash(raw) == op.Change.AfterSHA256 && sameAfterRename(id, op.After)
			matchesBefore := j.State != "staging" && hash(raw) == op.Change.BeforeSHA256 && sameAfterRename(id, op.Before)
			if !matchesAfter && !matchesBefore {
				syscall.Close(fd)
				return problem("E-IMPORT-RECOVERY", op.Change.Path, "modified stage retained")
			}
			er = syscall.Unlinkat(fd, op.Stage)
			if er == nil {
				er = syncFD(fd)
			}
		} else if !os.IsNotExist(readErr) {
			er = readErr
		}
		syscall.Close(fd)
		if er != nil {
			return er
		}
	}
	// Known private staging files may be partial after a write interruption. No
	// source exchange happens until the durable prepared journal exists.
	for _, n := range names {
		if n == "journal.json" {
			continue
		}
		if _, id, er := readAt(jf, n); er != nil {
			return er
		} else if id.UID != uint32(os.Geteuid()) || id.Links != 1 {
			return fmt.Errorf("unexpected journal file ownership")
		}
		if er := syscall.Unlinkat(jf, n); er != nil {
			return er
		}
	}
	if err = syscall.Unlinkat(jf, "journal.json"); err != nil && !os.IsNotExist(err) {
		return err
	}
	return removeEmptyJournal(root, jf)
}
func removeEmptyJournal(root, jf int) error {
	if err := syncFD(jf); err != nil {
		return err
	}
	if err := removeDirectoryAt(root, journalName); err != nil {
		return err
	}
	return syncFD(root)
}
