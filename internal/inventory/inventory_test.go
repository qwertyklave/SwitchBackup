package inventory

import "testing"

func TestParseConfigHuaweiAndAruba(t *testing.T) {
	huaweiCfg := `!Software Version V600R023C10SPC500
#
sysname SW-ACCESS-01
#
device board 1 board-type S5735-L48T4XE-A-V2
#
vlan batch 10 20 30 40
#
vlan 1
 description default-vlan
#
interface Vlanif10
 ip address 192.0.2.11 255.255.255.0
#
snmp-agent local-engineid 800007DB03AABBCCDDEEFF
#
return
`
	row := Row{IP: "192.0.2.11"}
	ParseConfig([]byte(huaweiCfg), "192.0.2.11", &row)
	if row.Model != "Huawei S5735-L48T4XE-A-V2" {
		t.Fatalf("model = %q", row.Model)
	}
	if row.Hostname != "SW-ACCESS-01" {
		t.Fatalf("hostname = %q", row.Hostname)
	}
	if row.Vlans != "1,10,20,30,40" {
		t.Fatalf("vlans = %q", row.Vlans)
	}
	if row.MngmVlan != "10" {
		t.Fatalf("mngmVlan = %q", row.MngmVlan)
	}
	if row.MACAddress != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("mac = %q", row.MACAddress)
	}

	arubaCfg := `config-file-header
SW-MGMT-01
vInstantOn_1930_2.6.0.0 (74)
SKU Description "Aruba Instant On 1930 24G 4SFP/SFP+ Switch JL682A"
@
!
vlan database
vlan 10,20,30,40,50,60,70
exit
hostname SW-MGMT-01
management vlan 10
!
interface vlan 10
 name mgmt-vlan
 ip address 192.0.2.248 255.255.255.0
!
`
	row2 := Row{IP: "192.0.2.248"}
	ParseConfig([]byte(arubaCfg), "192.0.2.248", &row2)
	if row2.Model != "Aruba Instant On 1930 24G 4SFP/SFP+ Switch JL682A" {
		t.Fatalf("aruba model = %q", row2.Model)
	}
	if row2.Hostname != "SW-MGMT-01" {
		t.Fatalf("aruba hostname = %q", row2.Hostname)
	}
	if row2.Vlans != "10,20,30,40,50,60,70" {
		t.Fatalf("aruba vlans = %q", row2.Vlans)
	}
	if row2.MngmVlan != "10" {
		t.Fatalf("aruba mngmVlan = %q", row2.MngmVlan)
	}
}

func TestParseHardwareOutput(t *testing.T) {
	huaweiOut := `
ESN of slot 1: TESTESN000000001
System bridge MAC address: aabb-ccdd-eeff
`
	r1 := Row{}
	ParseHardwareOutput(huaweiOut, &r1)
	if r1.SerialNumber != "TESTESN000000001" {
		t.Fatalf("huawei serial = %q", r1.SerialNumber)
	}
	if r1.MACAddress != "AA:BB:CC:DD:EE:FF" {
		t.Fatalf("huawei mac = %q", r1.MACAddress)
	}

	arubaCXOut := `
Hostname               : SW-DIST-01
Product Name           : Aruba 6000 24G CL4 4F 370W Sw (R8N87B)
Serial Number          : TESTSN0001
Base MAC Address       : 00:11:22:33:44:55
`
	r2 := Row{}
	ParseHardwareOutput(arubaCXOut, &r2)
	if r2.Model != "Aruba 6000 24G CL4 4F 370W Sw (R8N87B)" {
		t.Fatalf("cx model = %q", r2.Model)
	}
	if r2.SerialNumber != "TESTSN0001" {
		t.Fatalf("cx serial = %q", r2.SerialNumber)
	}
	if r2.MACAddress != "00:11:22:33:44:55" {
		t.Fatalf("cx mac = %q", r2.MACAddress)
	}

	// Huawei VRP V5 S6730-H24X6C display version + V600R023 chassis ESN
	s6730Out := `
Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S6730 V200R021C00SPC600)
Copyright (C) 2000-2021 HUAWEI TECH Co., Ltd.
HUAWEI S6730-H24X6C Routing Switch uptime is 120 days
ESN of chassis 1: TESTESN000002
`
	r3 := Row{}
	ParseHardwareOutput(s6730Out, &r3)
	if r3.Model != "Huawei S6730-H24X6C" {
		t.Fatalf("s6730 model = %q", r3.Model)
	}
	if r3.SerialNumber != "TESTESN000002" {
		t.Fatalf("v600 serial = %q", r3.SerialNumber)
	}

	// HP 2530 / ProCurve (ArubaOS-Switch) config + show system + show modules
	hp2530Cfg := `; J9772A Configuration Editor; Created on release #YA.16.11.0018
hostname "SW-FLOOR1-2530"
vlan 1
   name "DEFAULT_VLAN"
   no ip address
   exit
vlan 10
   name "MGMT"
   ip address 192.0.2.50 255.255.255.0
   exit
vlan 20
   name "USERS"
   exit
`
	hp2530Show := `
  Status and Counters - General System Information
  System Name        : SW-FLOOR1-2530
  Software revision  : YA.16.11.0018        Base MAC Addr      : 70106f-123456
  ROM Version        : YA.15.20             Serial Number      : TESTSN2530
  Chassis: 2530-48G-PoEP  J9772A         Serial Number:   TESTSN2530
`
	rHP := Row{IP: "192.0.2.50"}
	ParseConfig([]byte(hp2530Cfg), "192.0.2.50", &rHP)
	ParseHardwareOutput(hp2530Show, &rHP)
	if rHP.Model != "HPE 2530-48G-PoEP J9772A" {
		t.Fatalf("hp2530 model = %q", rHP.Model)
	}
	if rHP.Vlans != "1,10,20" || rHP.MngmVlan != "10" {
		t.Fatalf("hp2530 vlans=%q mngm=%q", rHP.Vlans, rHP.MngmVlan)
	}
	if rHP.SerialNumber != "TESTSN2530" || rHP.MACAddress != "70:10:6F:12:34:56" {
		t.Fatalf("hp2530 serial=%q mac=%q", rHP.SerialNumber, rHP.MACAddress)
	}

	// ArubaOS-CX 6000/6001 config with CIDR ip static
	cxCfg := `hostname SW-DIST-01
vlan 1,10,20,30,40,50,60
interface vlan 1
    ip static 198.51.100.200/24
`
	rCX := Row{IP: "198.51.100.200"}
	ParseConfig([]byte(cxCfg), "198.51.100.200", &rCX)
	if rCX.Vlans != "1,10,20,30,40,50,60" || rCX.MngmVlan != "1" {
		t.Fatalf("cx vlans=%q mngm=%q", rCX.Vlans, rCX.MngmVlan)
	}

	// HPE Comware 5130 manuinfo
	comwareOut := `
Slot 1 CPU 0:
DEVICE_NAME          : JG937A HPE 5130-48G-PoE+-4SFP+ EI Switch
DEVICE_SERIAL_NUMBER : TESTSN5130
MAC_ADDRESS          : 3C-A8-2A-12-34-56
`
	rCW := Row{}
	ParseHardwareOutput(comwareOut, &rCW)
	if rCW.Model != "JG937A HPE 5130-48G-PoE+-4SFP+ EI Switch" || rCW.SerialNumber != "TESTSN5130" || rCW.MACAddress != "3C:A8:2A:12:34:56" {
		t.Fatalf("comware got %+v", rCW)
	}
}
