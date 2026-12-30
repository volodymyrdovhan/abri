package main

import (
	"github.com/volodymyrdovhan/abri/internal/app"
	"github.com/volodymyrdovhan/abri/internal/linuxhost"
	"github.com/volodymyrdovhan/abri/internal/platform/linux"
	"github.com/volodymyrdovhan/abri/internal/safefs"
)

// Linux registers itself here.
func init() {
	hosts["linux"] = host{
		platform: func(root, home, named string, opt safefs.Options) hostPlatform {
			return linux.New(root, home).WithNamedHome(named).WithSafefs(opt)
		},
		rules: func(source app.RuleSource) app.RuleSource { return linuxhost.Rules(source) },
	}
}
