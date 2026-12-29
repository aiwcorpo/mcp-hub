// Package access turns identity-provider tokens into principals and group
// names into roles. The app never stores who belongs to which group: whatever
// the token says at the time of the call is the truth.
package access

import (
	"strings"
)

// Role is the level of access to one server. A higher role includes the lower ones.
type Role int

const (
	RoleNone Role = iota
	RoleRead
	RoleWrite
	RoleDestructive
)

func (r Role) String() string {
	switch r {
	case RoleRead:
		return "read"
	case RoleWrite:
		return "write"
	case RoleDestructive:
		return "destructive"
	}
	return "none"
}

// Levels are the group name suffixes, lowest first.
var levels = [...]struct {
	suffix string
	role   Role
}{
	{"read", RoleRead},
	{"write", RoleWrite},
	{"destructive", RoleDestructive},
}

// GroupNames returns the three group names that grant access to a server.
func GroupNames(prefix, serverID string) []string {
	out := make([]string, len(levels))
	for i, l := range levels {
		out[i] = prefix + serverID + "-" + l.suffix
	}
	return out
}

// AdminGroup is the group of portal administrators.
func AdminGroup(prefix string) string { return prefix + "admin" }

// Principal is the authenticated caller.
type Principal struct {
	Subject  string
	Username string
	Name     string
	Email    string
	// Groups holds only the groups that carry the configured prefix.
	Groups []string
	// Local marks the bootstrap admin, who has no IdP identity and cannot call MCP.
	Local  bool
	prefix string
}

// NewPrincipal keeps the groups with the prefix and drops everything else, so
// unrelated IdP groups never reach the app's state or logs.
func NewPrincipal(subject, username, name, email string, groups []string, prefix string) *Principal {
	p := &Principal{Subject: subject, Username: username, Name: name, Email: email, prefix: prefix}
	for _, g := range groups {
		g = strings.TrimPrefix(g, "/")
		if strings.HasPrefix(g, prefix) {
			p.Groups = append(p.Groups, g)
		}
	}
	return p
}

// NewLocalAdmin returns the principal of the bootstrap admin.
func NewLocalAdmin(username, prefix string) *Principal {
	return &Principal{Subject: "local:" + username, Username: username, Name: username, Local: true, prefix: prefix, Groups: []string{AdminGroup(prefix)}}
}

// DisplayName is what logs and the portal show for the user.
func (p *Principal) DisplayName() string {
	switch {
	case p.Username != "":
		return p.Username
	case p.Name != "":
		return p.Name
	case p.Email != "":
		return p.Email
	}
	return p.Subject
}

// IsAdmin reports whether the principal administers the portal.
func (p *Principal) IsAdmin() bool {
	if p.Local {
		return true
	}
	return p.has(AdminGroup(p.prefix))
}

func (p *Principal) has(group string) bool {
	for _, g := range p.Groups {
		if g == group {
			return true
		}
	}
	return false
}

// RoleFor is the highest role the groups of the principal give on a server.
// Administrators get no role from being administrators: administering the
// portal and calling tools are separate rights.
func (p *Principal) RoleFor(serverID string) Role {
	best := RoleNone
	for i, name := range GroupNames(p.prefix, serverID) {
		if p.has(name) && levels[i].role > best {
			best = levels[i].role
		}
	}
	return best
}
