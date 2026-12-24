//! A fake Windows machine. It answers as the built-in tools do, from tables.
use super::super::{parent, services, sys::Sys};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

/// Names of accounts and the text around the data, per language.
pub struct Lang { names: &'static [(&'static str, &'static str)], count: &'static str, deny_only: &'static str, pub target: &'static str }
pub const EN: Lang = Lang { names: &[], count: "Successfully processed 1 files; Failed processing 0 files", deny_only: "Group used for deny only", target: "Target" };
pub const DE: Lang = Lang {
    names: &[("Everyone", "Jeder"), (r"BUILTIN\Users", r"VORDEFINIERT\Benutzer"), (r"BUILTIN\Administrators", r"VORDEFINIERT\Administratoren"), (r"NT AUTHORITY\Authenticated Users", r"NT-AUTORITÄT\Authentifizierte Benutzer"),
        (r"NT AUTHORITY\INTERACTIVE", r"NT-AUTORITÄT\INTERAKTIV"), (r"NT AUTHORITY\SYSTEM", r"NT-AUTORITÄT\SYSTEM"), ("CREATOR OWNER", "ERSTELLER-BESITZER")],
    count: "1 Dateien erfolgreich verarbeitet, bei 0 Dateien ist ein Verarbeitungsfehler aufgetreten.", deny_only: "Nur für Verweigerung verwendete Gruppe", target: "Ziel",
};
pub const FR: Lang = Lang {
    names: &[("Everyone", "Tout le monde"), (r"BUILTIN\Users", r"BUILTIN\Utilisateurs"), (r"BUILTIN\Administrators", r"BUILTIN\Administrateurs"), (r"NT AUTHORITY\Authenticated Users", r"AUTORITE NT\Utilisateurs authentifiés"),
        (r"NT AUTHORITY\INTERACTIVE", r"AUTORITE NT\INTERACTIF"), (r"NT AUTHORITY\SYSTEM", r"AUTORITE NT\Système"), ("CREATOR OWNER", "CREATEUR PROPRIETAIRE")],
    count: "1 fichiers correctement traités ; échec du traitement de 0 fichiers", deny_only: "Groupe utilisé pour les refus seulement", target: "Cible ",
};
pub const ES: Lang = Lang {
    names: &[("Everyone", "Todos"), (r"BUILTIN\Users", r"BUILTIN\Usuarios"), (r"BUILTIN\Administrators", r"BUILTIN\Administradores"), (r"NT AUTHORITY\Authenticated Users", r"NT AUTHORITY\Usuarios autentificados"), (r"NT AUTHORITY\INTERACTIVE", r"NT AUTHORITY\INTERACTIVE"),
        ("CREATOR OWNER", "CREATOR OWNER")],
    count: "Se procesaron correctamente 1 archivos; error al procesar 0 archivos", deny_only: "Grupo usado solo para denegar", target: "Destino",
};

pub struct Machine {
    pub lang: &'static Lang,
    pub vars: BTreeMap<&'static str, String>,
    /// Key, and its values with type and data.
    pub reg: BTreeMap<String, Vec<(String, String, String)>>,
    /// Directories and files that exist; those without a list inherit one like on Windows.
    pub acl: BTreeMap<String, Vec<String>>,
    pub files: BTreeMap<String, Vec<u8>>,
    pub sc: BTreeMap<String, String>,
    pub keys: BTreeMap<String, String>,
    pub groups: Vec<(String, String)>,
    pub me: (String, String),
    pub privileges: Vec<&'static str>,
    pub text: BTreeMap<&'static str, String>,
    pub missing: BTreeSet<&'static str>,
    pub open_keys: BTreeMap<String, u32>,
    pub log: Mutex<Vec<String>>,
}

pub const SVC: &str = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services";
pub const NT: &str = r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
const DEFAULT_SERVICE: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)";
const DEFAULT_KEY: &str = "O:SYG:SYD:AI(A;CIID;KR;;;BU)(A;CIID;KA;;;BA)(A;CIID;KA;;;SY)(A;CIIOID;KA;;;CO)(A;CIID;KR;;;AC)(A;CIID;KR;;;S-1-15-3-1024-1065365936-1281604716-3511738428-1654721687-432734479-3232135806-4053264122-3456934681)";

/// Name, type, start, account, image path and service DLL of services on a fresh Windows 10, 11 or Server.
const SERVICES: &str = r#"
AJRouter|0x20|0x3|NT AUTHORITY\LocalService|%SystemRoot%\system32\svchost.exe -k LocalServiceNetworkRestricted -p|%SystemRoot%\System32\AJRouter.dll
ALG|0x10|0x3|NT AUTHORITY\LocalService|%SystemRoot%\System32\alg.exe|
Appinfo|0x20|0x3|LocalSystem|%SystemRoot%\system32\svchost.exe -k netsvcs -p|%SystemRoot%\System32\appinfo.dll
AudioSrv|0x10|0x2|NT AUTHORITY\LocalService|%SystemRoot%\System32\svchost.exe -k LocalServiceNetworkRestricted -p|%SystemRoot%\System32\Audiosrv.dll
BFE|0x20|0x2|NT AUTHORITY\LocalService|%systemroot%\system32\svchost.exe -k LocalServiceNoNetworkFirewall -p|%SystemRoot%\System32\bfe.dll
BITS|0x20|0x3|LocalSystem|%SystemRoot%\System32\svchost.exe -k netsvcs -p|%SystemRoot%\System32\qmgr.dll
cbdhsvc|0x60|0x2||%SystemRoot%\system32\svchost.exe -k ClipboardSvcGroup -p|%SystemRoot%\System32\cbdhsvc.dll
cbdhsvc_3f2a1|0xe0|0x2||C:\Windows\system32\svchost.exe -k ClipboardSvcGroup -p|
COMSysApp|0x10|0x3|LocalSystem|%SystemRoot%\system32\dllhost.exe /Processid:{02D4B3F1-FD88-11D1-960D-00805FC79235}|
CryptSvc|0x20|0x2|NT Authority\NetworkService|%SystemRoot%\system32\svchost.exe -k NetworkService -p|%SystemRoot%\system32\cryptsvc.dll
Dhcp|0x20|0x2|NT Authority\LocalService|%SystemRoot%\system32\svchost.exe -k LocalServiceNetworkRestricted -p|%SystemRoot%\system32\dhcpcore.dll
Dnscache|0x20|0x2|NT AUTHORITY\NetworkService|%SystemRoot%\system32\svchost.exe -k NetworkService -p|%SystemRoot%\System32\dnsrslvr.dll
edgeupdate|0x10|0x2|LocalSystem|"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe" /svc|
MicrosoftEdgeElevationService|0x10|0x3|LocalSystem|"C:\Program Files (x86)\Microsoft\Edge\Application\131.0.2903.86\elevation_service.exe"|
EventLog|0x20|0x2|NT AUTHORITY\LocalService|%SystemRoot%\System32\svchost.exe -k LocalServiceNetworkRestricted -p|%SystemRoot%\System32\wevtsvc.dll
Fax|0x10|0x3|NT AUTHORITY\NetworkService|%systemroot%\system32\fxssvc.exe|
FontCache|0x20|0x2|NT AUTHORITY\LocalService|%SystemRoot%\system32\svchost.exe -k LocalService -p|%SystemRoot%\system32\FntCache.dll
FontCache3.0.0.0|0x10|0x3|NT Authority\LocalService|%systemroot%\Microsoft.Net\Framework64\v3.0\WPF\PresentationFontCache.exe|
gpsvc|0x10|0x2|LocalSystem|%systemroot%\system32\svchost.exe -k netsvcs -p|%SystemRoot%\System32\gpsvc.dll
IKEEXT|0x20|0x3|LocalSystem|%systemroot%\system32\svchost.exe -k netsvcs -p|%SystemRoot%\System32\ikeext.dll
KeyIso|0x20|0x3|LocalSystem|%SystemRoot%\system32\lsass.exe|%SystemRoot%\system32\keyiso.dll
LanmanServer|0x20|0x2|LocalSystem|%SystemRoot%\system32\svchost.exe -k netsvcs -p|%SystemRoot%\system32\srvsvc.dll
MSDTC|0x10|0x3|NT AUTHORITY\NetworkService|%SystemRoot%\System32\msdtc.exe|
msiserver|0x10|0x3|LocalSystem|%systemroot%\system32\msiexec.exe /V|
NetTcpPortSharing|0x20|0x4|NT AUTHORITY\LocalService|%systemroot%\Microsoft.NET\Framework64\v4.0.30319\SMSvcHost.exe|
PerfHost|0x10|0x3|NT AUTHORITY\LocalService|%SystemRoot%\SysWow64\perfhost.exe|
Schedule|0x20|0x2|LocalSystem|%systemroot%\system32\svchost.exe -k netsvcs -p|%systemroot%\system32\schedsvc.dll
Sense|0x10|0x3|LocalSystem|"%ProgramFiles%\Windows Defender Advanced Threat Protection\MsSense.exe"|
Spooler|0x110|0x2|LocalSystem|%SystemRoot%\System32\spoolsv.exe|
sppsvc|0x10|0x2|NT AUTHORITY\NetworkService|%SystemRoot%\system32\sppsvc.exe|
TermService|0x20|0x3|NT Authority\NetworkService|%SystemRoot%\System32\svchost.exe -k NetworkService|%SystemRoot%\System32\termsrv.dll
TrustedInstaller|0x10|0x3|localSystem|%SystemRoot%\servicing\TrustedInstaller.exe|
VSS|0x10|0x3|LocalSystem|%systemroot%\system32\vssvc.exe|
wbengine|0x10|0x3|localSystem|"%systemroot%\system32\wbengine.exe"|
WdNisSvc|0x10|0x3|NT AUTHORITY\LocalService|"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\NisSrv.exe"|
WinDefend|0x10|0x2|LocalSystem|"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe"|
Winmgmt|0x20|0x2|localSystem|%systemroot%\system32\svchost.exe -k netsvcs -p|%SystemRoot%\system32\wbem\WMIsvc.dll
WMPNetworkSvc|0x10|0x3|NT AUTHORITY\NetworkService|"%PROGRAMFILES%\Windows Media Player\wmpnetwk.exe"|
wuauserv|0x20|0x3|LocalSystem|%systemroot%\system32\svchost.exe -k netsvcs -p|%systemroot%\system32\wuaueng.dll
ACPI|0x1|0x0||System32\drivers\ACPI.sys|
AFD|0x1|0x1||\SystemRoot\system32\drivers\afd.sys|
BasicDisplay|0x1|0x1||\SystemRoot\System32\DriverStore\FileRepository\basicdisplay.inf_amd64_7e9cb61920ccc040\BasicDisplay.sys|
MpKsl0a1b2c3d|0x1|0x1||\??\C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{5AAA6B1A-46C2-4F55-8B7C-0D8D5E1A6A3E}\MpKslDrv.sys|
Ntfs|0x2|0x3|||
WdFilter|0x2|0x0||system32\drivers\wd\WdFilter.sys|
"#;

/// Name, account, group and command of tasks on a fresh Windows.
const TASKS: &str = r#"
\MicrosoftEdgeUpdateTaskMachineCore|S-1-5-18||C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe|/c|
\OneDrive Standalone Update Task-S-1-5-21-1-2-3-1002|S-1-5-21-1-2-3-1002||%localappdata%\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe||
\Microsoft\Windows\.NET Framework\.NET Framework NGEN v4.0.30319|S-1-5-18||||
\Microsoft\Windows\Application Experience\PcaPatchDbTask|S-1-5-18||%windir%\system32\rundll32.exe|%windir%\system32\PcaSvc.dll,PcaPatchSdbTask|
\Microsoft\Windows\Application Experience\StartupAppTask||S-1-5-32-545|%windir%\system32\rundll32.exe|Startupscan.dll,SusRunTask|
\Microsoft\Windows\Bluetooth\UninstallDeviceTask|S-1-5-18||BthUdTask.exe|$(Arg0)|
\Microsoft\Windows\Defrag\ScheduledDefrag|S-1-5-18||%windir%\system32\defrag.exe|-c -h -k -g -$|
\Microsoft\Windows\DiskCleanup\SilentCleanup||S-1-5-32-545|%windir%\system32\cleanmgr.exe|/autoclean /d %systemdrive%|
\Microsoft\Windows\Servicing\StartComponentCleanup|S-1-5-18||||
\Microsoft\Windows\UpdateOrchestrator\Schedule Scan|S-1-5-18||%systemroot%\system32\usoclient.exe|StartScan|
\Microsoft\Windows\Windows Defender\Windows Defender Cache Maintenance|S-1-5-18||C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe|-IdleTask -TaskName WdCacheMaintenance|
\Microsoft\Windows\Windows Media Sharing\UpdateLibrary||S-1-5-11|"%ProgramFiles%\Windows Media Player\wmpnscfg.exe"||
\Microsoft\Windows\WwanSvc\OobeDiscovery|S-1-5-19||||
"#;

/// Access lists of fresh installations, as icacls prints them.
const ACLS: &str = r#"
C:\Windows|NT SERVICE\TrustedInstaller:(F)|NT SERVICE\TrustedInstaller:(CI)(IO)(F)|NT AUTHORITY\SYSTEM:(M)|NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)|BUILTIN\Administrators:(M)|BUILTIN\Administrators:(OI)(CI)(IO)(F)|BUILTIN\Users:(RX)|BUILTIN\Users:(OI)(CI)(IO)(GR,GE)|CREATOR OWNER:(OI)(CI)(IO)(F)|APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES:(RX)
C:\Windows\Temp|BUILTIN\Users:(CI)(S,WD,AD,X)|BUILTIN\Administrators:(F)|BUILTIN\Administrators:(OI)(CI)(IO)(F)|NT AUTHORITY\SYSTEM:(F)|NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)|CREATOR OWNER:(OI)(CI)(IO)(F)
C:\Windows\System32\config\SAM|NT AUTHORITY\SYSTEM:(I)(F)|BUILTIN\Administrators:(I)(F)
C:\Program Files|NT SERVICE\TrustedInstaller:(F)|NT SERVICE\TrustedInstaller:(CI)(IO)(F)|NT AUTHORITY\SYSTEM:(M)|NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)|BUILTIN\Administrators:(M)|BUILTIN\Administrators:(OI)(CI)(IO)(F)|BUILTIN\Users:(RX)|BUILTIN\Users:(OI)(CI)(IO)(GR,GE)|CREATOR OWNER:(OI)(CI)(IO)(F)
C:\Program Files (x86)|NT SERVICE\TrustedInstaller:(F)|NT SERVICE\TrustedInstaller:(CI)(IO)(F)|NT AUTHORITY\SYSTEM:(M)|NT AUTHORITY\SYSTEM:(OI)(CI)(IO)(F)|BUILTIN\Administrators:(M)|BUILTIN\Administrators:(OI)(CI)(IO)(F)|BUILTIN\Users:(RX)|BUILTIN\Users:(OI)(CI)(IO)(GR,GE)|CREATOR OWNER:(OI)(CI)(IO)(F)
C:\Program Files\Common Files|NT SERVICE\TrustedInstaller:(F)|BUILTIN\Users:(RX)|BUILTIN\Users:(OI)(CI)(IO)(GR,GE)
C:\Program Files\Windows Defender|NT SERVICE\TrustedInstaller:(F)|BUILTIN\Users:(RX)|BUILTIN\Users:(OI)(CI)(IO)(GR,GE)
C:\Program Files (x86)\Microsoft|BUILTIN\Administrators:(I)(OI)(CI)(F)|BUILTIN\Users:(I)(OI)(CI)(RX)
C:\ProgramData|NT AUTHORITY\SYSTEM:(OI)(CI)(F)|BUILTIN\Administrators:(OI)(CI)(F)|CREATOR OWNER:(OI)(CI)(IO)(F)|BUILTIN\Users:(OI)(CI)(RX)|BUILTIN\Users:(CI)(WD,AD,WEA,WA)
C:\ProgramData\Microsoft\Windows Defender|NT SERVICE\TrustedInstaller:(OI)(CI)(F)|NT AUTHORITY\SYSTEM:(OI)(CI)(F)|BUILTIN\Administrators:(OI)(CI)(F)|BUILTIN\Users:(RX)|BUILTIN\Users:(OI)(CI)(IO)(GR,GE)
C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp|NT AUTHORITY\SYSTEM:(I)(OI)(CI)(F)|BUILTIN\Administrators:(I)(OI)(CI)(F)|BUILTIN\Users:(I)(OI)(CI)(RX)|Everyone:(I)(OI)(CI)(RX)
"#;
const CLIENT_ROOT: &str = r"C:\|BUILTIN\Administrators:(OI)(CI)(F)|NT AUTHORITY\SYSTEM:(OI)(CI)(F)|BUILTIN\Users:(OI)(CI)(RX)|NT AUTHORITY\Authenticated Users:(OI)(CI)(IO)(M)|NT AUTHORITY\Authenticated Users:(AD)|Mandatory Label\High Mandatory Level:(OI)(NP)(IO)(NW)";
const SERVER_ROOT: &str = r"C:\|NT AUTHORITY\SYSTEM:(OI)(CI)(F)|BUILTIN\Administrators:(OI)(CI)(F)|BUILTIN\Users:(OI)(CI)(RX)|BUILTIN\Users:(CI)(AD)|BUILTIN\Users:(CI)(IO)(WD)|CREATOR OWNER:(OI)(CI)(IO)(F)";

impl Machine {
    pub fn new(lang: &'static Lang, product: &str, release: &str, build: &str, server: bool) -> Self {
        let mut m = Self {
            lang, reg: BTreeMap::new(), acl: BTreeMap::new(), files: BTreeMap::new(), sc: BTreeMap::new(), keys: BTreeMap::new(), text: BTreeMap::new(), missing: BTreeSet::new(), open_keys: BTreeMap::new(), log: Mutex::default(),
            vars: [("SystemRoot", r"C:\Windows"), ("COMPUTERNAME", "PC"), ("USERDOMAIN", "PC"), ("USERNAME", "bob"), ("USERPROFILE", r"C:\Users\bob"), ("ProgramFiles", r"C:\Program Files"), ("LOCALAPPDATA", r"C:\Users\bob\AppData\Local")].map(|(k, v)| (k, v.to_string())).into(),
            me: (r"pc\bob".into(), "S-1-5-21-1-2-3-1002".into()),
            groups: [("Everyone", "S-1-1-0"), (r"BUILTIN\Users", "S-1-5-32-545"), (r"NT AUTHORITY\INTERACTIVE", "S-1-5-4"), ("CONSOLE LOGON", "S-1-2-1"), (r"NT AUTHORITY\Authenticated Users", "S-1-5-11"), (r"NT AUTHORITY\This Organization", "S-1-5-15"),
                (r"NT AUTHORITY\Local account", "S-1-5-113"), ("LOCAL", "S-1-2-0"), (r"NT AUTHORITY\NTLM Authentication", "S-1-5-64-10"), (r"Mandatory Label\Medium Mandatory Level", "S-1-16-8192")].map(|(n, s)| (n.to_string(), s.to_string())).into(),
            privileges: vec!["SeShutdownPrivilege", "SeChangeNotifyPrivilege", "SeUndockPrivilege", "SeIncreaseWorkingSetPrivilege", "SeTimeZonePrivilege"],
        };
        m.set(NT, &[("ProductName", "REG_SZ", product), ("CurrentBuild", "REG_SZ", build), ("UBR", "REG_DWORD", "0x7e6"), ("InstallationType", "REG_SZ", if server { "Server" } else { "Client" }), ("EditionID", "REG_SZ", if server { "ServerStandard" } else if product.ends_with("Home") { "Core" } else { "Professional" }), (if server && build == "17763" { "ReleaseId" } else { "DisplayVersion" }, "REG_SZ", release)]);
        m.set(&format!(r"{NT}\Winlogon"), &[("Userinit", "REG_SZ", r"C:\Windows\system32\userinit.exe,"), ("Shell", "REG_SZ", "explorer.exe"), ("DefaultUserName", "REG_SZ", ""), ("AutoAdminLogon", "REG_SZ", "0")]);
        m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa", &[("LmCompatibilityLevel2", "REG_DWORD", "0x0"), ("NoLMHash", "REG_DWORD", "0x1"), ("LimitBlankPasswordUse", "REG_DWORD", "0x1")]);
        m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", &[("EnableLUA", "REG_DWORD", "0x1"), ("ConsentPromptBehaviorAdmin", "REG_DWORD", "0x5"), ("PromptOnSecureDesktop", "REG_DWORD", "0x1")]);
        m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", &[("SecurityHealth", "REG_EXPAND_SZ", r"%windir%\system32\SecurityHealthSystray.exe")]);
        m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", &[
            ("ComSpec", "REG_EXPAND_SZ", r"%SystemRoot%\system32\cmd.exe"), ("OS", "REG_SZ", "Windows_NT"), ("TEMP", "REG_EXPAND_SZ", r"%SystemRoot%\TEMP"), ("windir", "REG_EXPAND_SZ", "%SystemRoot%"),
            ("Path", "REG_EXPAND_SZ", r"%SystemRoot%\system32;%SystemRoot%;%SystemRoot%\System32\Wbem;%SYSTEMROOT%\System32\WindowsPowerShell\v1.0\;%SYSTEMROOT%\System32\OpenSSH\"),
        ]);
        for l in SERVICES.lines().filter(|l| !l.is_empty()) {
            let &[name, kind, start, account, image, dll] = l.split('|').collect::<Vec<_>>().as_slice() else { panic!("{l}") };
            m.service(name, image, account, start, kind, None);
            if !dll.is_empty() { m.set(&format!(r"{SVC}\{name}\Parameters"), &[("ServiceDll", "REG_EXPAND_SZ", dll), ("ServiceDllUnloadOnStop", "REG_DWORD", "0x1")]); }
        }
        // Some default descriptors differ. These let everybody start the service, and no more.
        m.sc.insert("wuauserv".into(), "D:(A;;CCLCSWRPLORC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)".into());
        m.sc.insert("WinDefend".into(), "D:(A;;CCLCSWRPLOCRRC;;;BU)(A;;CCLCSWRPLOCRRC;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWRPLOCRRC;;;IU)(A;;CCLCSWRPLOCRRC;;;SU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464)".into());
        m.sc.insert("scmanager".into(), "D:(A;;CC;;;AU)(A;;CCLCRPRC;;;IU)(A;;CCLCRPRC;;;SU)(A;;CCLCRPWPRC;;;SY)(A;;KA;;;BA)(A;;CC;;;AC)S:(AU;FA;KA;;;WD)(AU;OIIOFA;GA;;;WD)".into());
        m.sc.insert("Ntfs".into(), String::new());
        for l in ACLS.lines().filter(|l| !l.is_empty()).chain([if server { SERVER_ROOT } else { CLIENT_ROOT }]) {
            let mut p = l.split('|');
            let path = p.next().unwrap();
            m.acl.insert(path.into(), p.map(String::from).collect());
        }
        for f in [r"C:\Windows\servicing\TrustedInstaller.exe", r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe", r"C:\Program Files (x86)\Microsoft\Edge\Application\131.0.2903.86\elevation_service.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MsMpEng.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\NisSrv.exe", r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.24090.11-0\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\{5AAA6B1A-46C2-4F55-8B7C-0D8D5E1A6A3E}\MpKslDrv.sys", r"C:\Program Files\Windows Media Player\wmpnetwk.exe", r"C:\Program Files\Windows Media Player\wmpnscfg.exe",
            r"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe", r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\SMSvcHost.exe", r"C:\Windows\Microsoft.Net\Framework64\v3.0\WPF\PresentationFontCache.exe",
            r"C:\Program Files\WindowsApps\x", r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\desktop.ini"] { m.file(f, "MZ"); }
        // Setup leaves its answer file with the passwords wiped, and newer versions leave empty copies of the hives.
        m.file(r"C:\Windows\Panther\unattend.xml", "<unattend><AdministratorPassword>*SENSITIVE*DATA*DELETED*</AdministratorPassword></unattend>");
        m.file(r"C:\Windows\System32\config\RegBack\SAM", "");
        m.file(r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "dir\r\nGet-Date\r\n");
        m.file(r"C:\Users\Public\desktop.ini", "x");
        m.file(r"C:\Users\Default\ntuser.dat", "x");
        let hotfixes = if build == "26100" { "" } else { "HotFixID  \r\r\nKB5044273  \r\r\nKB5044020  \r\r\n\r\r\n" };
        if build == "26100" { m.missing.insert("wmic"); }
        m.text.extend([
            ("wmic", hotfixes.to_string()), ("hotfix", "KB5043080\r\nKB5044285\r\n".into()), ("tasklist", "\"System Idle Process\",\"0\",\"Services\",\"0\",\"8 K\"\r\n\"mysqld.exe\",\"1234\",\"Services\",\"0\",\"8.120 K\"\r\n".into()),
            ("netstat", "\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900\r\n  TCP    [::]:135               [::]:0                 LISTENING       900\r\n".into()),
            ("cmdkey", format!("\r\nCurrently stored credentials:\r\n\r\n    {0}: MicrosoftAccount:target=SSO_POP_Device\r\n    Type: Generic \r\n    User: 02abc\r\n    Saved for this logon only\r\n    \r\n    {0}: WindowsLive:target=virtualapp/didlogical\r\n    Type: Generic \r\n    \r\n", lang.target)),
            ("tasks", String::new()),
        ]);
        for l in TASKS.lines().filter(|l| !l.is_empty()) {
            let &[name, user, group, cmd, args, dir] = l.split('|').collect::<Vec<_>>().as_slice() else { panic!("{l}") };
            m.task(name, user, group, cmd, args, dir);
        }
        m
    }

    pub fn set(&mut self, key: &str, values: &[(&str, &str, &str)]) {
        let k = self.reg.entry(key.into()).or_default();
        for v in values {
            k.retain(|x| x.0 != v.0);
            k.push((v.0.into(), v.1.into(), v.2.into()));
        }
    }
    pub fn service(&mut self, name: &str, image: &str, account: &str, start: &str, kind: &str, file: Option<(&str, &[&str])>) {
        let mut v = vec![("Type", "REG_DWORD", kind), ("Start", "REG_DWORD", start), ("ErrorControl", "REG_DWORD", "0x1")];
        if !image.is_empty() { v.push(("ImagePath", "REG_EXPAND_SZ", image)); }
        if !account.is_empty() { v.push(("ObjectName", "REG_SZ", account)); }
        self.set(&format!(r"{SVC}\{name}"), &v);
        if let Some((f, acl)) = file { self.open(f, acl); }
    }
    /// A file or directory with an access list of its own.
    pub fn open(&mut self, path: &str, acl: &[&str]) { self.acl.insert(path.into(), acl.iter().map(|a| a.to_string()).collect()); }
    pub fn file(&mut self, path: &str, text: &str) { self.files.insert(path.into(), text.into()); }
    pub fn task(&mut self, name: &str, user: &str, group: &str, cmd: &str, args: &str, dir: &str) {
        let esc = |s: &str| s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;");
        let id = if user.is_empty() { format!("<GroupId>{group}</GroupId>") } else { format!("<UserId>{user}</UserId>") };
        let action = if cmd.is_empty() { "<ComHandler>\r\n      <ClassId>{84F0FAE1-C27B-4F6F-807B-28CF6F96287D}</ClassId>\r\n    </ComHandler>".to_string() } else {
            format!("<Exec>\r\n      <Command>{}</Command>\r\n      <Arguments>{}</Arguments>{}\r\n    </Exec>", esc(cmd), esc(args), if dir.is_empty() { String::new() } else { format!("\r\n      <WorkingDirectory>{dir}</WorkingDirectory>") })
        };
        *self.text.entry("tasks").or_default() += &format!("<!-- {name} -->\r\n<Task version=\"1.6\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo>\r\n    <URI>{name}</URI>\r\n  </RegistrationInfo>\r\n  \
            <Principals>\r\n    <Principal id=\"Author\">\r\n      {id}\r\n      <RunLevel>HighestAvailable</RunLevel>\r\n    </Principal>\r\n  </Principals>\r\n  <Settings>\r\n    <Hidden>true</Hidden>\r\n    <Enabled>true</Enabled>\r\n  </Settings>\r\n  \
            <Actions Context=\"Author\">\r\n    {action}\r\n  </Actions>\r\n</Task>\r\n\r\n");
    }
    pub fn group(&mut self, name: &str, sid: &str) { self.groups.push((name.into(), sid.into())); }
    pub fn admin(&mut self, elevated: bool) {
        self.group(r"BUILTIN\Administrators", "S-1-5-32-544");
        self.group(r"NT AUTHORITY\Local account and member of Administrators group", "S-1-5-114");
        if elevated {
            self.groups.retain(|g| g.1 != "S-1-16-8192");
            self.group(r"Mandatory Label\High Mandatory Level", "S-1-16-12288");
            self.privileges.extend(["SeIncreaseQuotaPrivilege", "SeSecurityPrivilege", "SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege", "SeBackupPrivilege", "SeRestorePrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege", "SeManageVolumePrivilege"]);
        }
    }

    fn local(&self, s: &str) -> String { self.lang.names.iter().find_map(|(en, l)| s.strip_prefix(en).filter(|r| r.is_empty() || r.starts_with(':')).map(|r| format!("{l}{r}"))).unwrap_or_else(|| s.into()) }
    fn known(&self, path: &str) -> Option<bool> {
        let (p, below) = (path.to_lowercase(), format!(r"{}\", path.trim_end_matches('\\').to_lowercase()));
        if self.files.keys().any(|k| k.to_lowercase() == p) { return Some(false); }
        self.acl.keys().chain(self.files.keys()).map(|k| k.to_lowercase()).any(|k| k == p || k.starts_with(&below)).then_some(true)
    }
    /// The list of an object, or the part of its parent's list that it inherits.
    fn list_of(&self, path: &str) -> Option<Vec<String>> {
        if let Some((_, a)) = self.acl.iter().find(|(k, _)| k.eq_ignore_ascii_case(path)) { return Some(a.clone()); }
        let dir = self.known(path)?;
        let up = self.list_of(parent(path)?)?;
        Some(up.iter().filter_map(|a| {
            let (oi, ci) = (a.contains("(OI)"), a.contains("(CI)"));
            let (who, rights) = (a.split_once(":(")?.0, a.rsplit_once('(')?.1);
            if a.contains("(NP)") || who == "CREATOR OWNER" { return None; }
            match dir {
                false if oi => Some(format!("{who}:(I)({rights}")),
                true if ci => Some(format!("{who}:(I){}(CI)({rights}", if oi { "(OI)" } else { "" })),
                _ => None,
            }
        }).collect())
    }

    fn reg(&self, args: &[&str]) -> String {
        let full = args[1].replace("HKLM\\", "HKEY_LOCAL_MACHINE\\").replace("HKCU\\", "HKEY_CURRENT_USER\\").to_lowercase();
        let (all, value) = (args.contains(&"/s"), args.iter().position(|a| *a == "/v").map(|i| args[i + 1].to_lowercase()));
        let mut out = String::new();
        for (k, vals) in &self.reg {
            let low = k.to_lowercase();
            let direct = low.strip_prefix(&full).and_then(|r| r.strip_prefix('\\')).is_some_and(|r| !r.contains('\\'));
            if low != full && !(all && low.starts_with(&format!(r"{full}\"))) {
                if direct && value.is_none() { out += &format!("{k}\r\n"); }
                continue;
            }
            let rows: Vec<_> = vals.iter().filter(|v| value.as_ref().is_none_or(|n| v.0.to_lowercase() == *n)).collect();
            if value.is_some() && rows.is_empty() { continue; }
            out += &format!("\r\n{k}\r\n");
            for (n, t, d) in rows { out += &format!("    {n}    {t}    {d}\r\n"); }
            if !all { out += "\r\n"; }
        }
        if all { out += "\r\nSuchergebnisse: 1 Übereinstimmung(en) gefunden.\r\n"; }
        out
    }
}

impl Sys for Machine {
    fn run(&self, tool: &'static str, args: &[&str]) -> Option<String> {
        self.log.lock().unwrap().push(format!("{tool} {}", args.join(" ")));
        if self.missing.contains(tool) { return None; }
        let text = |k: &str| self.text.get(k).cloned().unwrap_or_default();
        let csv = |rows: Vec<Vec<String>>| rows.iter().map(|r| format!("\"{}\"\r\n", r.join("\",\""))).collect::<String>();
        Some(match (tool, args) {
            ("reg", _) => self.reg(args),
            ("whoami", ["/user", ..]) => csv(vec![vec![self.me.0.clone(), self.me.1.clone()]]),
            ("whoami", ["/groups", ..]) => csv(self.groups.iter().map(|(n, s)| vec![self.local(n), "Alias".into(), s.clone(), if s.starts_with("S-1-16") { String::new() } else if s == "S-1-5-32-544" { self.lang.deny_only.into() } else { "Mandatory group, Enabled by default, Enabled group".into() }]).collect()),
            ("whoami", _) => csv(self.privileges.iter().map(|p| vec![p.to_string(), "Beschreibung".into(), "Disabled".into()]).collect()),
            ("icacls", [path]) => match self.list_of(path) {
                Some(a) => format!("{path} {}\r\n\r\n{}\r\n", a.iter().map(|a| self.local(a)).collect::<Vec<_>>().join(&format!("\r\n{}", " ".repeat(path.chars().count() + 1))), self.lang.count),
                None => "Successfully processed 0 files; Failed processing 1 files\r\n".into(),
            },
            ("sc", ["sdshow", name]) => format!("\r\n{}\r\n", self.sc.get(*name).map_or(DEFAULT_SERVICE, String::as_str)),
            ("schtasks", _) => format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Tasks>\r\n{}</Tasks>\r\n", text("tasks")),
            ("powershell", [.., script]) if script.contains("Get-Acl") => self.reg.keys().filter_map(|k| k.strip_prefix("HKEY_LOCAL_MACHINE\\")).filter(|k| k.contains(r"\Services\") || k.ends_with(r"\Services") || services::RUN_KEYS.contains(k))
                .map(|k| format!("Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\{k}|{}\r\n", self.keys.get(k).map_or(DEFAULT_KEY, String::as_str))).collect(),
            ("powershell", _) => text("hotfix"),
            (t, _) => text(t),
        })
    }
    fn var(&self, name: &str) -> Option<String> { self.vars.get(name).cloned() }
    fn read(&self, path: &str, cap: usize) -> Option<Vec<u8>> { self.files.iter().find(|(k, _)| k.eq_ignore_ascii_case(path)).map(|(_, b)| b[..b.len().min(cap)].to_vec()) }
    fn list(&self, dir: &str) -> Option<Vec<(String, bool)>> {
        let below = format!(r"{}\", dir.trim_end_matches('\\').to_lowercase());
        let set: BTreeSet<_> = self.files.keys().chain(self.acl.keys()).filter(|k| k.to_lowercase().starts_with(&below) && k.len() > below.len()).map(|k| {
            let name = k[below.len()..].split('\\').next().unwrap().to_string();
            let is_dir = self.known(&format!(r"{}\{name}", dir.trim_end_matches('\\'))) == Some(true);
            (name, is_dir)
        }).collect();
        (!set.is_empty()).then(|| set.into_iter().collect())
    }
    fn exists(&self, path: &str) -> Option<bool> { path.to_lowercase().starts_with("c:\\").then(|| self.known(path).is_some()) }
    fn key_rights(&self, key: &str) -> u32 { self.open_keys.get(key).copied().unwrap_or(0) }
    fn failures(&self) -> Vec<String> { self.missing.iter().map(|t| format!("{t}: not available")).collect() }
}
