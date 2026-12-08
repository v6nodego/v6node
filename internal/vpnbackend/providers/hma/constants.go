package hma

import "time"

const (
	// DefaultSEHost is the Avast/NLOK se-platform API host (discovery, passage, aladdin, elysium).
	DefaultSEHost = "https://api.se-platform.com"
	// DefaultAvastLicenseHost is the Avast license lookup host (step 1).
	DefaultAvastLicenseHost = "https://my-win.avast.com"

	// Static public client identity embedded in the official HMA Windows client (not an account secret).
	SEClientAPIKey  = "DECE424681E71043331A3DB13CB0905E03EB605478F1584055ED0EECE80A3E01"
	SEClientName    = "GVPN"
	SEClientType    = "hma101"
	SEClientVersion = "26.9.12397"
	SEPlatformID    = "win-x86-64"
	SESDKVersion    = "win-" + SEClientVersion
	SEOstype        = "Windows 10 Pro"
	SEOSVersion     = "10.0.19045"

	// Vaar headers for Avast license query (step 1).
	AvastAppBuildVersion   = "12397"
	AvastAppIPMProduct     = "78"
	AvastAppProductBrand   = "PRIVAX"
	AvastAppProductEdition = "HMA_VPN_CONSUMER"
	AvastAppProductMode    = "PAID"

	// DefaultHMATenantID is the NLOK tenant GUID shared by all HMA devices.
	DefaultHMATenantID = "3bfdc5ab-a90f-4503-8349-34d0991d33a3"
	ElysiumRenewUser   = "nsv"

	// OpenVPN connection parameters for HMA gen-vpn.com gateways.
	OpenVPNUDPPort    = 1194
	OpenVPNServerName = "openvpn.gen-vpn.com"
	OpenVPNMTU        = 1400

	// DeviceCredentialsValidity matches the HMA app's 7-day passage credential refresh cycle.
	DeviceCredentialsValidity = 7 * 24 * time.Hour
	GeosCacheTTL              = 12 * time.Hour
	TokenRefreshSkew          = 5 * time.Minute
)
