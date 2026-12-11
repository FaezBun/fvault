package vault

import "testing"

func usagePayload(t *testing.T) *Payload {
	t.Helper()
	v, _ := newTestVault(t)
	for _, name := range []string{"alpha", "beta", "gamma"} {
		if err := v.Payload.AddEntry(DefaultFolder, name, Entry{Password: "pw-" + name}); err != nil {
			t.Fatalf("AddEntry(%s): %v", name, err)
		}
	}
	return v.Payload
}

func TestBumpCopyCount(t *testing.T) {
	p := usagePayload(t)
	if err := p.BumpCopyCount(DefaultFolder, "alpha"); err != nil {
		t.Fatalf("BumpCopyCount: %v", err)
	}
	if err := p.BumpCopyCount(DefaultFolder, "alpha"); err != nil {
		t.Fatalf("BumpCopyCount: %v", err)
	}
	entry, _ := p.GetEntry(DefaultFolder, "alpha")
	if entry.CopyCount != 2 {
		t.Fatalf("copy count = %d, want 2", entry.CopyCount)
	}
	// Copying is usage metadata: UpdatedAt and the audit log stay untouched.
	entry2, _ := p.GetEntry(DefaultFolder, "beta")
	if entry.UpdatedAt != entry2.UpdatedAt {
		t.Errorf("UpdatedAt changed by copy: %q vs %q", entry.UpdatedAt, entry2.UpdatedAt)
	}
	auditBefore := len(p.Audit)
	_ = p.BumpCopyCount(DefaultFolder, "alpha")
	if len(p.Audit) != auditBefore {
		t.Error("audit log should not grow on copy")
	}
	if err := p.BumpCopyCount(DefaultFolder, "missing"); err == nil {
		t.Fatal("expected error for missing entry")
	}
}

func TestListByUsage(t *testing.T) {
	p := usagePayload(t)
	for i := 0; i < 3; i++ {
		if err := p.BumpCopyCount(DefaultFolder, "gamma"); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.BumpCopyCount(DefaultFolder, "beta"); err != nil {
		t.Fatal(err)
	}
	view := p.ListByUsage()
	if len(view) != 3 {
		t.Fatalf("len = %d", len(view))
	}
	if view[0].Name != "gamma" || view[0].CopyCount != 3 {
		t.Fatalf("first = %+v, want gamma/3", view[0])
	}
	if view[1].Name != "beta" || view[1].CopyCount != 1 {
		t.Fatalf("second = %+v, want beta/1", view[1])
	}
	if view[2].Name != "alpha" || view[2].CopyCount != 0 {
		t.Fatalf("third = %+v, want alpha/0", view[2])
	}
}

func TestUpdateEntryPreservesCopyCount(t *testing.T) {
	p := usagePayload(t)
	for i := 0; i < 4; i++ {
		if err := p.BumpCopyCount(DefaultFolder, "alpha"); err != nil {
			t.Fatal(err)
		}
	}
	entry, _ := p.GetEntry(DefaultFolder, "alpha")
	entry.Password = "new-password"
	if err := p.UpdateEntry(DefaultFolder, "alpha", entry); err != nil {
		t.Fatalf("UpdateEntry: %v", err)
	}
	updated, _ := p.GetEntry(DefaultFolder, "alpha")
	if updated.CopyCount != 4 {
		t.Fatalf("copy count after update = %d, want 4", updated.CopyCount)
	}
}

func TestMoveEntryPreservesCopyCount(t *testing.T) {
	p := usagePayload(t)
	for i := 0; i < 2; i++ {
		if err := p.BumpCopyCount(DefaultFolder, "alpha"); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.EnsureFolder("other"); err != nil {
		t.Fatal(err)
	}
	entry, _ := p.GetEntry(DefaultFolder, "alpha")
	if err := p.MoveEntry(DefaultFolder, "other", "alpha", entry); err != nil {
		t.Fatalf("MoveEntry: %v", err)
	}
	moved, _ := p.GetEntry("other", "alpha")
	if moved.CopyCount != 2 {
		t.Fatalf("copy count after move = %d, want 2", moved.CopyCount)
	}
}
