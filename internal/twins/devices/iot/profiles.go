package iot

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"
)

// Profile defines hardware, firmware, protocol, and vendor identity defaults
// for a simulated IoT or smart-building device.
type Profile struct {
	ID              string
	Aliases         []string
	DisplayName     string
	Manufacturer    string
	Model           string
	DeviceType      string
	FirmwareVersion string
	ReleaseDate     string
	HardwareID      string
	Bootloader      string
	SysDescr        string
	SysObjectID     string
	DefaultLocation string
	RTSPServer      string
	RTSPPath        string
	BACnetDeviceID  uint32
	BACnetVendorID  uint16
	EnableRTSP      bool
	EnableMQTT      bool
	EnableBACnet    bool
	EnableHTTP      bool
	EnableHTTPS     bool
	EnableSNMP      bool
}

var builtinProfiles = []Profile{
	{
		ID:              "axis_camera",
		Aliases:         []string{"axis", "axis-p3265-lve", "p3265-lve", "camera", "ip_camera"},
		DisplayName:     "AXIS P3265-LVE Network Camera",
		Manufacturer:    "AXIS",
		Model:           "AXIS P3265-LVE",
		DeviceType:      "Network Camera",
		FirmwareVersion: "11.11.65",
		ReleaseDate:     "2025-02-14",
		HardwareID:      "7A3",
		Bootloader:      "U-Boot 2023.04-axis",
		SysDescr:        "AXIS P3265-LVE Network Camera; Firmware 11.11.65",
		SysObjectID:     ".1.3.6.1.4.1.368.1.2.3265",
		DefaultLocation: "Building A - Main Entrance",
		RTSPServer:      "Axis-RTSP/11.11.65",
		RTSPPath:        "/axis-media/media.amp",
		BACnetDeviceID:  103265,
		BACnetVendorID:  368,
		EnableRTSP:      true,
		EnableMQTT:      false,
		EnableBACnet:    false,
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
	},
	{
		ID:              "hikvision_nvr",
		Aliases:         []string{"hikvision", "ds-7616ni-k2", "nvr"},
		DisplayName:     "Hikvision DS-7616NI-K2 NVR",
		Manufacturer:    "Hikvision",
		Model:           "DS-7616NI-K2",
		DeviceType:      "NVR",
		FirmwareVersion: "V4.74.000 build 240915",
		ReleaseDate:     "2024-09-15",
		HardwareID:      "DS-7616NI-K2-HW2",
		Bootloader:      "U-Boot 2021.10-hik",
		SysDescr:        "Hikvision DS-7616NI-K2 Network Video Recorder V4.74.000",
		SysObjectID:     ".1.3.6.1.4.1.39165.1.7616",
		DefaultLocation: "Building A - Security MDF",
		RTSPServer:      "Hikvision-RTSP/4.74",
		RTSPPath:        "/Streaming/Channels/101",
		BACnetDeviceID:  107616,
		BACnetVendorID:  916,
		EnableRTSP:      true,
		EnableMQTT:      false,
		EnableBACnet:    false,
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
	},
	{
		ID:              "mqtt_gateway",
		Aliases:         []string{"gateway", "iot_gateway", "bms_gateway"},
		DisplayName:     "Smart-Building IoT MQTT Gateway",
		Manufacturer:    "Simverse Building Systems",
		Model:           "SB-GW-400",
		DeviceType:      "IoT Gateway",
		FirmwareVersion: "3.4.2-lts",
		ReleaseDate:     "2025-05-01",
		HardwareID:      "SBGW400-REV3",
		Bootloader:      "U-Boot 2024.01",
		SysDescr:        "Simverse Smart-Building IoT MQTT/BACnet Gateway SB-GW-400 v3.4.2-lts",
		SysObjectID:     ".1.3.6.1.4.1.41112.1.400",
		DefaultLocation: "Building A - Floor 2 Telecom Closet",
		RTSPServer:      "SB-GW-RTSP/3.4",
		RTSPPath:        "/live/stream1",
		BACnetDeviceID:  200400,
		BACnetVendorID:  260,
		EnableRTSP:      false,
		EnableMQTT:      true,
		EnableBACnet:    true,
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
	},
	{
		ID:              "badge_controller",
		Aliases:         []string{"hid", "hid_vertx", "vertx", "v1000", "access_controller"},
		DisplayName:     "HID VertX V1000 Access Controller",
		Manufacturer:    "HID Global",
		Model:           "VertX V1000",
		DeviceType:      "Access Controller",
		FirmwareVersion: "2.2.7.568",
		ReleaseDate:     "2024-11-20",
		HardwareID:      "V1000-EVO-R2",
		Bootloader:      "VertX-Boot 1.9",
		SysDescr:        "HID Global VertX V1000 Networked Access Controller Firmware 2.2.7.568",
		SysObjectID:     ".1.3.6.1.4.1.20162.1.1000",
		DefaultLocation: "Building A - North Lobby Access Panel",
		RTSPServer:      "VertX/2.2",
		RTSPPath:        "/live/door1",
		BACnetDeviceID:  301000,
		BACnetVendorID:  342,
		EnableRTSP:      false,
		EnableMQTT:      true,
		EnableBACnet:    false,
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
	},
	{
		ID:              "smart_thermostat",
		Aliases:         []string{"thermostat", "hvac", "hvac_thermostat"},
		DisplayName:     "Building HVAC Smart Thermostat",
		Manufacturer:    "Honeywell Commercial",
		Model:           "T10-BAC-Pro",
		DeviceType:      "HVAC Thermostat",
		FirmwareVersion: "4.1.8",
		ReleaseDate:     "2025-01-18",
		HardwareID:      "T10BAC-HW4",
		Bootloader:      "MCU-Boot 2.1",
		SysDescr:        "Honeywell Commercial T10-BAC-Pro Smart Building Thermostat v4.1.8",
		SysObjectID:     ".1.3.6.1.4.1.2136.1.200",
		DefaultLocation: "Building A - Floor 3 Zone 2",
		RTSPServer:      "HVAC/4.1",
		RTSPPath:        "/live/hvac",
		BACnetDeviceID:  400200,
		BACnetVendorID:  17,
		EnableRTSP:      false,
		EnableMQTT:      true,
		EnableBACnet:    true,
		EnableHTTP:      true,
		EnableHTTPS:     true,
		EnableSNMP:      true,
	},
}

// DefaultProfileID is used when no profile is specified in configuration.
const DefaultProfileID = "axis_camera"

// ResolveProfile returns the Profile matching name or alias, falling back to axis_camera.
func ResolveProfile(name string) Profile {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		return builtinProfiles[0]
	}
	for _, p := range builtinProfiles {
		if p.ID == norm {
			return p
		}
		for _, alias := range p.Aliases {
			if alias == norm {
				return p
			}
		}
	}
	return builtinProfiles[0]
}

// Profiles returns a copy of all built-in IoT device profiles.
func Profiles() []Profile {
	out := make([]Profile, len(builtinProfiles))
	copy(out, builtinProfiles)
	return out
}

func deterministicMAC(id string, profile string) string {
	sum := sha256.Sum256([]byte("simverse:iot:mac:" + id + ":" + profile))
	// Locally administered unicast MAC prefix or realistic OUI.
	var prefix [3]byte
	switch profile {
	case "axis_camera":
		prefix = [3]byte{0xAC, 0xCC, 0x8E} // Axis Communications OUI
	case "hikvision_nvr":
		prefix = [3]byte{0xBC, 0xAD, 0x28} // Hikvision OUI
	case "badge_controller":
		prefix = [3]byte{0x00, 0x06, 0x8E} // HID Global OUI
	default:
		prefix = [3]byte{0x02, 0x53, 0x56} // Simverse locally administered OUI
	}
	return fmt.Sprintf("%02X:%02X:%02X:%02X:%02X:%02X",
		prefix[0], prefix[1], prefix[2], sum[0], sum[1], sum[2])
}

func deterministicSerial(id string, profile string) string {
	sum := sha256.Sum256([]byte("simverse:iot:serial:" + id + ":" + profile))
	n := binary.BigEndian.Uint32(sum[:4]) % 90000000
	switch profile {
	case "axis_camera":
		return fmt.Sprintf("ACCC8E%06X", n&0xFFFFFF)
	case "hikvision_nvr":
		return fmt.Sprintf("DS-7616NI-K220240915CCRR%08d", n+10000000)
	case "badge_controller":
		return fmt.Sprintf("V1000-%08d", n+10000000)
	case "smart_thermostat":
		return fmt.Sprintf("T10BAC-%08d", n+10000000)
	default:
		return fmt.Sprintf("SBGW-%08d", n+10000000)
	}
}
