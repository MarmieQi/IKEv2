package store

import (
	"context"
	"testing"
	"time"
)

func TestAuditLogsFilterAndPagination(t *testing.T) {
	ctx := context.Background()
	db, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	entries := []AuditEntry{
		{CreatedAt: base, Level: "普通", Module: "IKEv2", Actor: "alice", Message: "alice登录成功"},
		{CreatedAt: base.Add(time.Minute), Level: "警告", Module: "PPTP", Actor: "system", Message: "PPTP 认证失败 IP:1.2.3.4"},
		{CreatedAt: base.Add(2 * time.Minute), Level: "拦截", Module: "PPTP", Actor: "system", Message: "PPTP 防爆破封禁 IP:1.2.3.4"},
		{CreatedAt: base.Add(3 * time.Minute), Level: "普通", Module: "管理后台", Actor: "admin", Message: "管理员登录成功"},
	}
	for _, e := range entries {
		if err := db.AddAuditLog(ctx, e); err != nil {
			t.Fatal(err)
		}
	}
	all, total, err := db.ListAuditLogs(ctx, "", "", 2, 0)
	if err != nil || total != 4 || len(all) != 2 || all[0].Actor != "admin" {
		t.Fatalf("unexpected page 1: total=%d len=%d first=%+v err=%v", total, len(all), all, err)
	}
	pptpOnly, pTotal, err := db.ListAuditLogs(ctx, "", "PPTP", 10, 0)
	if err != nil || pTotal != 2 || len(pptpOnly) != 2 {
		t.Fatalf("unexpected PPTP filter: total=%d len=%d err=%v", pTotal, len(pptpOnly), err)
	}
	blocked, bTotal, err := db.ListAuditLogs(ctx, "拦截", "PPTP", 10, 0)
	if err != nil || bTotal != 1 || len(blocked) != 1 || blocked[0].Level != "拦截" {
		t.Fatalf("unexpected level+module filter: total=%d items=%+v err=%v", bTotal, blocked, err)
	}
}

func TestAuditThrottlePerKeyAndGlobalCap(t *testing.T) {
	now := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	th := NewAuditThrottle()
	th.now = func() time.Time { return now }

	// Same IP+reason allowed once per minute.
	if !th.Allow("ikev2|1.2.3.4|IKE 协议/配置不匹配") {
		t.Fatal("first write should be allowed")
	}
	if th.Allow("ikev2|1.2.3.4|IKE 协议/配置不匹配") {
		t.Fatal("duplicate write within cooldown should be suppressed")
	}
	now = now.Add(auditKeyCooldown + time.Second)
	if !th.Allow("ikev2|1.2.3.4|IKE 协议/配置不匹配") {
		t.Fatal("write after cooldown should be allowed")
	}

	// Global cap prevents botnet spray from thrashing disk.
	allowed := 1 // already used 1 slot in the new window
	for i := 0; i < auditGlobalMaxBurst+10; i++ {
		if th.Allow("ikev2|10.0.0." + string(rune('a'+i%26)) + "|" + string(rune('0'+i/26))) {
			allowed++
		}
	}
	if allowed != auditGlobalMaxBurst {
		t.Fatalf("expected global cap %d, allowed %d", auditGlobalMaxBurst, allowed)
	}
}
