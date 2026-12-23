package service

import (
	"errors"
	"fmt"
	"log"

	"ai-infra-gateway/internal/db"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var ErrHoldRelease = errors.New("解除调度暂停失败")

// AccessGuard owns only the holds it created. An earlier suspension must
// survive a failed operation or a runner check without full verification.
type AccessGuard struct {
	gw        *Gateway
	resources []string
	added     []string
}

func (g *Gateway) Guard(resources ...string) (*AccessGuard, error) {
	a := &AccessGuard{gw: g, resources: resources}
	for _, r := range resources {
		var n int64
		if err := g.gdb.Model(&db.AccessHold{}).Where("resource = ?", r).Count(&n).Error; err != nil {
			a.Close()
			return nil, err
		}
		if n == 0 {
			if err := g.gdb.Create(&db.AccessHold{Resource: r}).Error; err != nil {
				a.Close()
				return nil, err
			}
			a.added = append(a.added, r)
		}
	}
	return a, nil
}

// Close is only a fallback for early returns. Do not release on panic.
func (a *AccessGuard) Close() {
	if v := recover(); v != nil {
		panic(v)
	}
	if err := a.Finish(false); err != nil {
		log.Printf("[ERROR] failed to release temporary holds: %v", err)
	}
}

// Finish must run before reporting success. Only full verification or
// retirement of the resource may clear a previous hold.
func (a *AccessGuard) Finish(resolve bool) error {
	// Even a failure to begin the release transaction is final. A deferred
	// Close must not make the resource available after we reported failure.
	defer func() { a.added = nil }()
	return a.Commit(resolve, nil)
}

// Commit removes holds in the same transaction as the local change, and
// forgets in-memory suspensions only after a successful commit.
func (a *AccessGuard) Commit(resolve bool, change func(*gorm.DB) error) error {
	keys := a.resources
	if !resolve {
		keys = nil
		for _, r := range a.added {
			if _, keep := a.gw.holds.Load(r); !keep {
				keys = append(keys, r)
			}
		}
	}
	if change == nil && len(keys) == 0 {
		return nil
	}
	err := a.gw.gdb.Transaction(func(tx *gorm.DB) error {
		if change != nil {
			if err := change(tx); err != nil {
				return err
			}
		}
		// Do not let deferred cleanup retry a failed release after the
		// caller has already received a failure.
		a.added = nil
		if len(keys) == 0 {
			return nil
		}
		if err := tx.Where("resource IN ?", keys).Delete(&db.AccessHold{}).Error; err != nil {
			return fmt.Errorf("%w: %w", ErrHoldRelease, err)
		}
		return nil
	})
	if err == nil {
		for _, key := range keys {
			a.gw.holds.Delete(key)
		}
	}
	return err
}

// Hold blocks new requests even if storage is unavailable. A separate record
// survives restart when the host or policy table alone cannot be updated.
func (g *Gateway) Hold(resource string) {
	g.holds.Store(resource, true)
	if err := g.gdb.Clauses(clause.OnConflict{DoNothing: true}).Create(&db.AccessHold{Resource: resource}).Error; err != nil {
		log.Printf("[ERROR] %s blocked in memory only: %v", resource, err)
	}
}

func (g *Gateway) Held(resource string) bool {
	if _, ok := g.holds.Load(resource); ok {
		return true
	}
	var n int64
	return g.gdb.Model(&db.AccessHold{}).Where("resource = ?", resource).Count(&n).Error != nil || n != 0
}
