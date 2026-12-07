package banner

import (
	"strings"

	common "github.com/webappsgo/casreg/src/common/banner"
	"github.com/webappsgo/casreg/src/common/i18n"
)

type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionURL        string
	I2PURL          string
	SMTPAddress     string
	AdminToken      string
	SetupURL        string
	Lang            string
	Color           bool
	Emoji           bool
	EmojiSet        bool
}

func serverBanner(info ServerBannerInfo) common.Banner {
	t := func(key string) string { return i18n.Translate(info.Lang, key) }
	modeIcon := "🔒"
	if strings.HasPrefix(info.AppMode, "debug") {
		modeIcon = "🐛"
	} else if strings.HasPrefix(info.AppMode, "development") {
		modeIcon = "🔧"
	}
	b := common.Banner{Micro: info.AppName, Color: info.Color, Emoji: info.Emoji, EmojiSet: info.EmojiSet}
	b.Groups = append(b.Groups,
		[]common.Line{{Plain: info.AppName + " · " + info.Version, Fancy: "🚀 " + info.AppName + " · 📦 " + info.Version}},
		[]common.Line{{Icon: modeIcon, Plain: t("cli.running_in_mode_label") + ": " + info.AppMode}},
	)
	var overlays []common.Line
	for _, item := range []struct{ icon, key, value string }{
		{"🧅", "cli.banner_onion_label", info.OnionURL},
		{"🔗", "cli.banner_i2p_label", info.I2PURL},
		{"📧", "cli.banner_smtp_label", info.SMTPAddress},
	} {
		if item.value != "" {
			overlays = append(overlays, common.Line{Icon: item.icon, Plain: t(item.key) + ": " + item.value})
		}
	}
	if len(overlays) > 0 {
		b.Groups = append(b.Groups, overlays)
	}
	var tail []common.Line
	for _, address := range info.URLs {
		tail = append(tail, common.Line{Icon: "📡", Plain: t("cli.banner_listening_label") + " " + address})
	}
	tail = append(tail, common.Line{Icon: "✅", Plain: t("cli.banner_started_label") + " " + info.StartupDatetime})
	b.Groups = append(b.Groups, tail)
	if len(info.URLs) > 0 {
		b.Micro += " " + info.URLs[0]
	}
	if info.AdminToken != "" {
		b.After = append(b.After, t("cli.banner_admin_token_label")+": "+info.AdminToken)
	}
	if info.SetupURL != "" {
		b.After = append(b.After, t("cli.banner_setup_url_label")+": "+info.SetupURL)
	}
	return b
}

func PrintServerStartupBanner(info ServerBannerInfo) { common.Print(serverBanner(info)) }
