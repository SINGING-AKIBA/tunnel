package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"tunnel/deploy"
	"tunnel/internal/config"
)

type serviceAccount struct {
	name, group string
	uid, gid    int
}

// install 已校验有效用户为 root。只信任通过系统账户库核对的身份，
// 不把 sudo 环境变量的原始值写进 systemd 单元。
func installerAccount(sudoUID, sudoUser string) (serviceAccount, error) {
	if sudoUID == "" && sudoUser == "" {
		sudoUID = "0"
	}
	uid, err := serviceID(sudoUID)
	if err != nil {
		return serviceAccount{}, errors.New("无法确认安装账号，请检查 SUDO_UID")
	}
	u, err := user.LookupId(sudoUID)
	if err != nil || u.Uid != sudoUID || (sudoUser != "" && u.Username != sudoUser) {
		return serviceAccount{}, errors.New("安装账号不存在或与 sudo 身份不一致，请检查 SUDO_USER 和 SUDO_UID")
	}
	gid, err := serviceID(u.Gid)
	if err != nil {
		return serviceAccount{}, errors.New("安装账号的主组 ID 无效")
	}
	account := serviceAccount{name: u.Uid, group: u.Gid, uid: uid, gid: gid}
	// 非标准名称可能含有 systemd 说明符，使用已核对的数字 ID。
	if unitAccountName.MatchString(u.Username) {
		account.name = u.Username
	}
	if g, err := user.LookupGroupId(u.Gid); err == nil && unitAccountName.MatchString(g.Name) {
		account.group = g.Name
	}
	return account, nil
}

var unitAccountName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.-]*$`)

func serviceID(id string) (int, error) {
	n, err := strconv.ParseUint(id, 10, 32)
	if err != nil || n == 0xffffffff || n == 65535 || strconv.Itoa(int(n)) != id {
		return 0, errors.New("无效的服务账号 ID")
	}
	return int(n), nil
}

const unitHeader = "# tunnel-server install "

func serviceUnit(account serviceAccount) string {
	unit := strings.ReplaceAll(deploy.ServerUnit, "\r\n", "\n")
	unit = strings.Replace(unit, "\nUser=tunnel\nGroup=tunnel\n", "\nUser="+account.name+"\nGroup="+account.group+"\n", 1)
	// 记录原属主和正文校验值。升级时只替换未经过管理员编辑的单元。
	return fmt.Sprintf("%s%d %s\n%s", unitHeader, account.uid, unitDigest(unit), unit)
}

func unitDigest(unit string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(unit)))
}

// 旧版没有文件头，按换行符统一为 LF 的原版模板精确匹配。
const (
	legacyInstaller = "774c1b5df71208c8d4c754d1eb54bac513f1cc2f2b29ab0dc9f69447a84619c1" // fae7ce5
	legacyManual    = "f3d5f673628c42140c96830d428ce47a011bc824ba470c1dca97ea393075d9ec" // ec1052c
)

func installedUnitOwner(path string) (previousUID int, managed bool, err error) {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return -1, true, nil
	}
	if err != nil {
		return -1, false, err
	}
	if !info.Mode().IsRegular() {
		return -1, false, fmt.Errorf("已有服务文件 %s 不是常规文件，请检查其指向", path)
	}
	// 管理员用 systemctl edit 添加的配置优先于主单元，可能覆盖运行身份。
	overrides, err := os.ReadDir(path + ".d")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return -1, false, err
	}
	for _, entry := range overrides {
		if strings.HasSuffix(entry.Name(), ".conf") {
			return -1, false, nil
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return -1, false, err
	}
	unit := strings.ReplaceAll(string(data), "\r\n", "\n")
	if digest := unitDigest(unit); digest == legacyInstaller || digest == legacyManual || unit == strings.ReplaceAll(deploy.ServerUnit, "\r\n", "\n") {
		u, err := user.Lookup("tunnel")
		if err != nil {
			return -1, false, fmt.Errorf("无法核对旧服务账号 tunnel: %w", err)
		}
		uid, err := serviceID(u.Uid)
		return uid, true, err
	}
	header, body, _ := strings.Cut(unit, "\n")
	metadata, ok := strings.CutPrefix(header, unitHeader)
	id, digest, _ := strings.Cut(metadata, " ")
	uid, err := serviceID(id)
	if !ok || err != nil || unitDigest(body) != digest {
		return -1, false, nil
	}
	return uid, true, nil
}

// 只接管本程序生成的标准文件。先核对所有属主和链接，再通过同一描述符修改，
// 不递归修改其他文件，也不根据可由旧用户编辑的 JSON 访问任意路径。
func withServiceData(dir *os.File, previousUID int, account serviceAccount, publish func() error) (result error) {
	stat, err := dir.Stat()
	if err != nil {
		return err
	}
	dirStat := stat.Sys().(*syscall.Stat_t)
	owner := int(dirStat.Uid)
	valid := func(uid int) bool { return uid == 0 || uid == previousUID || uid == account.uid }
	if !valid(owner) {
		return fmt.Errorf("%s 已属于其他用户，请核对目录归属后再安装", dir.Name())
	}
	if previousUID == account.uid && owner == account.uid && int(dirStat.Gid) == account.gid && stat.Mode().Perm()&0022 == 0 {
		return publish()
	}
	defaults := config.DefaultServerConfig()
	names := []string{"server.json", defaults.ControlTLSCertPath, defaults.ControlTLSKeyPath,
		defaults.WireGuardStatePath, "server.json.wireguard.key", "server.json.wireguard-state.json"}
	files := []*os.File{dir}
	for _, name := range names {
		path := filepath.Join(dir.Name(), name)
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("无法安全打开 %s，请核对链接和权限: %w", path, err)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		st := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || st.Nlink != 1 || !valid(int(st.Uid)) {
			return fmt.Errorf("无法安全迁移 %s，请核对文件类型、链接和属主", path)
		}
		if int(st.Uid) != account.uid || int(st.Gid) != account.gid {
			files = append(files, f)
		}
	}
	// 发布失败时按相反顺序恢复属主，最后恢复目录访问权。
	for _, f := range files {
		info, err := f.Stat()
		if err != nil {
			return err
		}
		old := info.Sys().(*syscall.Stat_t)
		if err := f.Chown(account.uid, account.gid); err != nil {
			return err
		}
		defer func() {
			if result != nil {
				result = errors.Join(result, f.Chown(int(old.Uid), int(old.Gid)))
			}
		}()
		if f == dir {
			if err := dir.Chmod(0700 | (stat.Mode().Perm() & 0050)); err != nil {
				return err
			}
			defer func() {
				if result != nil {
					result = errors.Join(result, dir.Chmod(stat.Mode()))
				}
			}()
		}
	}
	return publish()
}
