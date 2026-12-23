package accounts

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/crypto/md4"
	"ikev2/manager/internal/settings"
	"ikev2/manager/internal/store"
	"ikev2/manager/internal/vpn"
)

func (s *Service) SetConnectionSettings(ctx context.Context, name string, limits store.Limits, address, pptpAddress string) (bool, error) {
	if limits.MaxSessions < 0 || limits.MaxSessions > 65535 ||
		limits.UploadMbps < 0 || limits.UploadMbps > 10000 ||
		limits.DownloadMbps < 0 || limits.DownloadMbps > 10000 {
		return false, errors.New("共享数须在 0–65535 之间，速率须在 0–10000 Mbps 之间")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	account, err := s.Store.Account(ctx, name)
	if err != nil {
		return false, err
	}
	address = strings.TrimSpace(address)
	pptpAddress = strings.TrimSpace(pptpAddress)
	ipChanged := address != account.PreferredIP
	pptpIPChanged := pptpAddress != account.PPTPPreferredIP
	if ipChanged {
		if err := s.validatePreferredIP(ctx, account.Name, address); err != nil {
			return false, err
		}
	}
	if pptpIPChanged {
		if err := s.validatePPTPPreferredIP(ctx, account.Name, pptpAddress); err != nil {
			return false, err
		}
	}
	limitsChanged := limits != account.Limits
	account.Limits, account.PreferredIP, account.PPTPPreferredIP = limits, address, pptpAddress
	if limitsChanged || ipChanged || pptpIPChanged {
		if err := s.Store.SaveConnectionSettings(ctx, account, limitsChanged, ipChanged, pptpIPChanged); err != nil {
			return false, err
		}
	}
	if limitsChanged || pptpIPChanged || account.Pending {
		if err := s.apply(ctx, account); err != nil {
			return ipChanged, err
		}
	}
	return ipChanged, nil
}

func (s *Service) validatePreferredIP(ctx context.Context, name, address string) error {
	values, err := s.Store.VPNSettings(ctx)
	if err != nil {
		return err
	}
	preferred, err := s.Store.PreferredIPs(ctx)
	if err != nil {
		return err
	}
	if address == "" {
		delete(preferred, name)
	} else {
		preferred[name] = address
	}
	_, _, err = settings.PoolConfig(settings.Pool(values), "", preferred)
	return err
}

func (s *Service) validatePPTPPreferredIP(ctx context.Context, name, address string) error {
	values, err := s.Store.VPNSettings(ctx)
	if err != nil {
		return err
	}
	preferred, err := s.Store.PPTPPreferredIPs(ctx)
	if err != nil {
		return err
	}
	if address == "" {
		delete(preferred, name)
	} else {
		preferred[name] = address
	}
	return settings.ValidatePPTPPreferredIPs(settings.PPTPPool(values), values["VPN_MODE"], preferred)
}

func (s *Service) SaveVPNSettings(ctx context.Context, values store.VPNSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	preferred, err := s.Store.PreferredIPs(ctx)
	if err != nil {
		return err
	}
	if _, _, err := settings.PoolConfig(settings.Pool(values), "", preferred); err != nil {
		return err
	}
	if settings.PPTPEnabled(values) {
		pptpPreferred, err := s.Store.PPTPPreferredIPs(ctx)
		if err != nil {
			return err
		}
		if err := settings.ValidatePPTPPreferredIPs(settings.PPTPPool(values), values["VPN_MODE"], pptpPreferred); err != nil {
			return err
		}
	}
	return s.Store.SaveVPNSettings(ctx, values)
}

var validName = regexp.MustCompile("^[a-zA-Z0-9_.@-]+$")

func ValidName(name string) bool { return len(name) <= 255 && validName.MatchString(name) }

func PasswordHash(password string) ([]byte, error) {
	if password == "" || !utf8.ValidString(password) || strings.ContainsAny(password, "\r\n\x00") {
		return nil, errors.New("密码不能为空，且必须是有效文本")
	}
	units := utf16.Encode([]rune(password))
	data := make([]byte, len(units)*2)
	for i, unit := range units {
		binary.LittleEndian.PutUint16(data[2*i:], unit)
	}
	hash := md4.New()
	hash.Write(data)
	return hash.Sum(nil), nil
}

type Service struct {
	Store *store.Store
	VPN   vpn.Gateway
	mu    sync.Mutex
}

// LoadAtStartup restores credentials to a fresh strongSwan instance.
func (s *Service) LoadAtStartup(ctx context.Context, items []store.Account) error {
	for _, account := range items {
		if account.Enabled {
			if err := s.VPN.Apply(ctx, account); err != nil {
				return fmt.Errorf("加载 VPN 账号 %s: %w", account.Name, err)
			}
		}
		if account.Pending {
			if err := s.Store.Applied(ctx, account.Name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) Change(ctx context.Context, action, name, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidName(name) {
		return errors.New("用户名只能包含字母、数字和 _ . @ -")
	}
	var account store.Account
	if action == "add" {
		hash, err := PasswordHash(password)
		if err != nil {
			return err
		}
		account = store.Account{Name: name, Hash: hash, Enabled: true}
		if err := s.Store.Add(ctx, account); err != nil {
			return err
		}
	} else {
		var err error
		account, err = s.Store.Account(ctx, name)
		if err != nil {
			return err
		}
		switch action {
		case "reset":
			account.Hash, err = PasswordHash(password)
			if err != nil {
				return err
			}
		case "enable":
			account.Enabled = true
		case "disable", "delete":
			account.Enabled = false
		case "apply":
			return s.apply(ctx, account)
		default:
			return errors.New("未知的账号操作")
		}
		if err := s.Store.Update(ctx, account); err != nil {
			return err
		}
	}
	if action == "delete" {
		if err := s.VPN.Apply(ctx, account); err != nil {
			return fmt.Errorf("已保存账号 %s 的禁用状态，VPN 撤销失败，请重试删除: %w", account.Name, err)
		}
		return s.Store.DeleteAccount(ctx, account.Name)
	}
	return s.apply(ctx, account)
}

func (s *Service) apply(ctx context.Context, account store.Account) error {
	if err := s.VPN.Apply(ctx, account); err != nil {
		return fmt.Errorf("已保存 %s，但 VPN 应用失败: %w", account.Name, err)
	}
	return s.Store.Applied(ctx, account.Name)
}
