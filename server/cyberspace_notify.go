package server

import (
	"context"
	"log"

	"github.com/just805/pangu/cyberspace"
	"github.com/just805/pangu/notify"
)

// notifyCyberspaceChange enqueues an independent event kind. Existing channels
// opt in via filter.on_cyberspace_change; finding severity/keyword filters do
// not apply because this is not a vulnerability.
func (s *Server) notifyCyberspaceChange(favoriteID int64, name string, changeID int64, d cyberspace.Diff) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	snap := notify.Snapshot{
		Kind: notify.EventCyberspaceChange, FavoriteID: favoriteID, FavoriteName: name,
		AddedCount: len(d.Added), RemovedCount: len(d.Removed), ChangedCount: len(d.Changed),
	}
	if _, err := s.m.pg.AddNotificationEvent(context.Background(), notify.EventCyberspaceChange, 0, snap); err != nil {
		log.Printf("[cyberspace] 写入变更通知事件失败: %v", err)
		return
	}
	_ = s.m.pg.Cyberspace().MarkChangeNotified(context.Background(), changeID)
}
