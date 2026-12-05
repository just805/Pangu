package db

import (
	"context"
	"database/sql"
	"net"
	"strconv"
	"strings"

	"github.com/just805/pangu/cyberspace"
)

// FindCyberspaceAssetID returns the asset row that the corresponding upsert
// will merge into. It mirrors the mapping in server.upsertCyberspaceAsset;
// callers use it only to distinguish created vs existing in import receipts.
func (s *AssetStore) FindCyberspaceAssetID(r cyberspace.Result) int64 {
	host := strings.TrimSpace(firstAssetString(r.Domain, r.Host))
	ip := strings.TrimSpace(r.IP)
	if net.ParseIP(host) != nil && ip == "" {
		ip = host
	}
	var query string
	var arg any
	switch {
	case r.URL != "" || (r.Port > 0 && (r.Protocol == "http" || r.Protocol == "https")):
		u := r.URL
		if u == "" {
			u = r.Protocol + "://" + host + ":" + strconv.Itoa(r.Port)
		}
		query, arg = `SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1`, normalizeURL(u)
	case r.Port > 0:
		service := r.Protocol
		if service == "" {
			service = "unknown"
		}
		query = `SELECT id FROM assets WHERE type='service' AND service_type='other'
 AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`
		row := s.db.QueryRow(query, domainForAsset(host), ip, r.Port, strings.ToLower(service))
		var id int64
		if row.Scan(&id) == nil {
			return id
		}
		return 0
	case ip != "":
		query, arg = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, ip
	case host != "":
		if net.ParseIP(host) != nil {
			query, arg = `SELECT id FROM assets WHERE type='ip' AND ip=$1`, host
		} else if root, _ := RootDomain(host); root != "" && strings.EqualFold(root, host) {
			query, arg = `SELECT id FROM assets WHERE type='root_domain' AND domain=$1`, DomainKey(host)
		} else {
			query, arg = `SELECT id FROM assets WHERE type='subdomain' AND domain=$1`, DomainKey(host)
		}
	default:
		return 0
	}
	var id int64
	if err := s.db.QueryRow(query, arg).Scan(&id); err != nil {
		if err != sql.ErrNoRows {
			return 0
		}
		return 0
	}
	return id
}

func firstAssetString(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// SetCyberspaceAssetCompany attributes an imported asset to the selected
// company without creating any company_scope authorization rule. Explicit
// ownership from another company is never overwritten.
func (s *AssetStore) SetCyberspaceAssetCompany(ctx context.Context, assetID, companyID int64) (bool, error) {
	if assetID <= 0 || companyID <= 0 {
		return false, nil
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE assets SET company_id=$2, company_source='explicit'
WHERE id=$1 AND (company_id IS NULL OR company_id=$2 OR company_source<>'explicit')`, assetID, companyID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

func domainForAsset(host string) string {
	if net.ParseIP(host) != nil {
		return ""
	}
	return host
}
