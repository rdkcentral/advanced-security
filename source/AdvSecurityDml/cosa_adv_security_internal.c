/*
 *
 * Copyright 2016 Comcast Cable Communications Management, LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 * SPDX-License-Identifier: Apache-2.0
*/

/**************************************************************************

    module: cosa_adv_security_internal.c

        For COSA Data Model Library Development

    -------------------------------------------------------------------

    description:

        This file implements back-end apis for the COSA Data Model Library

**************************************************************************/

#include "cosa_adv_security_internal.h"
#include "cosa_adv_security_dml.h"
#include "cosa_adv_security_webconfig.h"
#ifdef NETWORK_INTELLIGENCE
#include "cosa_network_intelligence_webconfig.h"
#endif
#include "ccsp_psm_helper.h"
#include <sysevent/sysevent.h>
#include <time.h>
#include "cJSON.h"
#include <ccsp/platform_hal.h>
#include <syscfg/syscfg.h>
#include <sys/sysinfo.h>
#include "safec_lib_common.h"
#include "secure_wrapper.h"
#include <rbus/rbus.h>
#include <sys/stat.h>
#include <ev.h>
#include <pthread.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#if defined(_COSA_BCM_MIPS_)
#include <ccsp/dpoe_hal.h>
#else
#include <ccsp/cm_hal.h>
#endif
#if !(_COSA_BCM_MIPS_ || _COSA_DRG_TPG_ || CONFIG_CISCO)
#include <autoconf.h>
#endif

#ifdef WIFI_DATA_COLLECTION
#include "cujoagent_dcl_api.h"
#endif

/* sysevent definations */
#define ADVSEC_SYSEVENT_BRIDGE_MODE_EVENT "bridge_mode"
#define ADVSEC_SYSEVENT_CLOUD_HOST_IP "advsec_host_ip"
#define ADVSEC_SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT "mapt_config_flag"
#define ADVSEC_SYSEVENT_CURRENT_WAN_IFNAME_EVENT "current_wan_ifname"

#define LEVL_DML "Device.WiFi.Levl"
#define SPEEDTEST_STATUS_DML "Device.IP.Diagnostics.X_RDKCENTRAL-COM_SpeedTest.Status"
#define SPEEDTEST_TIMEOUT_DML "Device.IP.Diagnostics.X_RDK_SpeedTest.SubscriberUnPauseTimeOut"
#define ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH "/tmp/advsec_networkintelligence_enabled"
#define CUJONICLI_PATH "/usr/bin/cujo-ni-cli"
#define CUJONICLI_SET_QOSD_ENABLE_JSON "{\"method\":\"set_configs\", \"configs\": {\"cujoniqos.daemon.enable\": %d}}"
#define CUJONICLI_TIMEOUT_MS 5000
#define CUJONICLI_POLL_US 50000

#define ADVSEC_WAIT_FOR_TIMEOUT (60 * 60)
#define MAX_VALUE 32
#define MAX_INTERFACE_SIZE 16
#define COMMAND_MAX 256
#define BUFFERSIZE_MAX  256
#define ADVSEC_LOOKUP_EXCEED_COUNT_FILE "/tmp/advsec_lkup_exceed_cnt"

#ifdef DOWNLOADMODULE_ENABLE
#define TEMP_DOWNLOAD_LOCATION "/tmp/cujo_dnld"
#else
#define TEMP_DOWNLOAD_LOCATION ""
#endif

#define ADVSEC_CONFIG_PARAMS_DIR_PATH "/tmp/advsec_config_params"
#define ADVSEC_CONFIG_PARAMS_MODEL_PATH "/tmp/advsec_config_params/MODEL"
#define ADVSEC_CONFIG_PARAMS_MNCF_PATH "/tmp/advsec_config_params/MANUFACTURER"
#define ADVSEC_CONFIG_PARAMS_FW_PATH "/tmp/advsec_config_params/FWVER"
#define ADVSEC_CONFIG_PARAMS_HW_PATH "/tmp/advsec_config_params/HWVER"
#define ADVSEC_CONFIG_PARAMS_CM_MAC_PATH "/tmp/advsec_config_params/CMMAC"
#define ADVSEC_INITIALIZED_FILE_PATH "/tmp/advsec_initialized"
#define ADVSEC_WIFIDCL_INIT_FILE_PATH "/tmp/advsec_wifidcl_init"
#define ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH "/tmp/advsec_networkintelligence_activated"
#define ADVSEC_CLOUD_HOST "/tmp/advsec_cloud_host"
#define ADVSEC_CLOUD_IP "/tmp/advsec_cloud_ipv4"
#define ADVSEC_DEFAULT_CM_MAC "00:1A:2B:11:22:33"
#define SAFEBRO_CONFIG_FILE_PATH "/tmp/safebro.json"
#define ADVSEC_PRIMARY_WAN_IF_NAME "erouter0"

/* Logrotate configuration for agent.txt and cujo-ni.txt */
#define ADVSEC_AGENT_LOG_FILE "/rdklogs/logs/agent.txt"
#define ADVSEC_AGENT_LOG_MAX_SIZE (2 * 1024 * 1024)  /* 2MB */
#define ADVSEC_LOG_MONITOR_INTERVAL 5.0  /* Check every 5 seconds */
#define LOGROTATE_BINARY "/usr/sbin/logrotate"
#define ADVSEC_AGENT_LOGROTATE_CONF "/etc/logrotate.d/advsec-agent"

#ifdef NETWORK_INTELLIGENCE
#define ADVSEC_NI_LOG_FILE "/rdklogs/logs/cujo-ni.txt"
#define ADVSEC_NI_LOGROTATE_CONF "/etc/logrotate.d/advsec-ni"
#endif

#ifdef CONFIG_CISCO
#define CONFIG_VENDOR_NAME  "Cisco"
#endif

#if (_COSA_BCM_MIPS_ || _COSA_DRG_TPG_)
#define CONFIG_VENDOR_NAME "ARRIS Group, Inc."
#endif

#define NUM_SYSEVENT_TYPES (sizeof(advSysEvent_type_table)/sizeof(advSysEvent_type_table[0]))

#if defined(_PLATFORM_RASPBERRYPI_) || defined(_PLATFORM_TURRIS_) || defined(_XER5_PRODUCT_REQ_) || defined(_PLATFORM_BANANAPI_R4_)
#include "ccsp_vendor.h"
#endif

rbusHandle_t rbus_handle;

extern ANSC_HANDLE bus_handle;
extern char g_Subsystem[32];
extern COSA_DATAMODEL_AGENT* g_pAdvSecAgent;

static char *g_DeviceFingerPrintEnabled = "Advsecurity_DeviceFingerPrint";
static char *g_AdvSecuritySBEnabled       = "Advsecurity_SafeBrowsing";
static char *g_AdvSecuritySFEnabled       = "Advsecurity_Softflowd";
static char *g_DeviceFingerPrintLogginPeriod = "Advsecurity_LoggingPeriod";
static char *g_DeviceFingerPrintLogLevel = "Advsecurity_LogLevel";
static char *g_AdvSecCustomEndpointURL = "Advsecurity_CustomEndpointURL";
static char *g_AdvSecDefaultEndpointURL = "Advsecurity_DefaultEndpointURL";
static char *g_AdvSecurityLookupTimeout = "Advsecurity_LookupTimeout";
static char *g_AdvParentalControl = "Adv_PCActivate";
static char *g_PrivacyProtection = "Adv_PPActivate";

static char *g_RabidMemoryLimit = "Advsecurity_RabidMemoryLimit";
static char *g_RabidMacCacheSize = "Advsecurity_RabidMacCacheSize";
static char *g_RabidDNSCacheSize = "Advsecurity_RabidDNSCacheSize";

static char *g_PrivacyProtectionEnabled = "Adv_PrivProtRFCEnable";
static char *g_AdvParentalControlEnabled = "Adv_PCRFCEnable";
static char *g_DeviceFingerPrintICMPv6Enabled = "Adv_DFICMPv6RFCEnable";
static char *g_WSDiscoveryAnalysisEnabled = "Adv_WSDisAnaRFCEnable";
static char *g_AdvSecOTMEnabled = "Adv_AdvSecOTMRFCEnable";
static char *g_AdvSecUserSpaceEnabled = "Adv_AdvSecUserSpaceRFCEnable";
static char *g_RaptrEnabled = "Adv_RaptrRFCEnable";
#ifdef NETWORK_INTELLIGENCE
static char *g_AdvSecNetworkIntelligenceEnabled = "Adv_AdvSecNetworkIntelligenceRFCEnable";
static char *g_NetworkIntelligenceMemoryLimit = "Advsecurity_NetworkIntelligenceMemoryLimit";
STATIC pthread_mutex_t ni_speedtest_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ni_speedtest_cond = PTHREAD_COND_INITIALIZER;
static struct timespec ni_speedtest_timeout;
STATIC BOOL ni_speedtest_thread_running = FALSE;
static BOOL ni_speedtest_wake_early = FALSE;
static char *g_NetworkIntelligenceActivate = "Adv_AdvSecNetworkIntelligenceActivate";
#endif
#ifdef WIFI_DATA_COLLECTION
static char *g_AdvWifiDataCollection = "Adv_WifiDataCollectionRFCEnable";
static char *g_LevlEnabled = "Adv_LevlRFCEnable";
#ifdef MLO_SUPPORTED
static char *g_DFMLOEnabled = "Adv_DFMLORFCEnable";
#endif // MLO_SUPPORTED
#endif // WIFI_DATA_COLLECTION
static char *g_AdvSecAgentEnabled = "Adv_AdvSecAgentRFCEnable";
static char *g_AdvSecSafeBrowsingEnabled = "Adv_AdvSecSafeBrowsingRFCEnable";
static char *g_AdvSecCujoTelemetryWiFiFPEnabled = "Adv_AdvSecCujoTelemetryWiFiFPRFCEnable";
static char *g_AdvSecCujoTracerEnabled = "Adv_AdvSecCujoTracerRFCEnable";
static char *g_AdvSecCujoTelemetryEnabled = "Adv_AdvSecCujoTelemetryRFCEnable";
// SATE - Sentry at the Edge
static char *g_AdvSecSATEEnabled = "Adv_SATERFCEnable";
static char *g_AdvSecTCPTrackerFilterDevicesEnabled = "Adv_TCPTrackerFilterDevicesRFCEnable";
static char *g_AdvSecDoHBlockingEnabled = "Adv_DoHBlockingRFCEnable";
static char *g_AdvSecDNSECHBlockingEnabled = "Adv_DNSECHBlockingRFCEnable";

pthread_mutex_t logMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t logCond = PTHREAD_COND_INITIALIZER;
static BOOL logReady = FALSE;
static char prevWanIfname[MAX_INTERFACE_SIZE] = {0};
STATIC char prevBridgeMode[2] = {0};

void advsec_handle_sysevent_async(void);
static void advsec_start_logger_thread(void);
static void* advsec_log_monitor_thread(void* arg);
static void advsec_start_log_monitor_thread(void);
static BOOL WaitForLoggerTimeout(ULONG period);
enum advSysEvent_e{
    SYSEVENT_BRIDGE_MODE_EVENT,
    SYSEVENT_CLOUD_HOST_IP,
    SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT,
    SYSEVENT_CURRENT_WAN_IFNAME_EVENT,
};

/*Structure defined to get the AdvSysEvent Noti type from the given Event names */

typedef struct advSysEvent_pair{
  char                 *name;
  enum advSysEvent_e   event;
} ADV_SYSEVENT_PAIR;

ADV_SYSEVENT_PAIR advSysEvent_type_table[] = {
  { ADVSEC_SYSEVENT_BRIDGE_MODE_EVENT,              SYSEVENT_BRIDGE_MODE_EVENT            },
  { ADVSEC_SYSEVENT_CLOUD_HOST_IP,                  SYSEVENT_CLOUD_HOST_IP                },
  { ADVSEC_SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT,     SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT   },
  { ADVSEC_SYSEVENT_CURRENT_WAN_IFNAME_EVENT,       SYSEVENT_CURRENT_WAN_IFNAME_EVENT   },
};

int get_advSysEvent_type_from_name(char *name, enum advSysEvent_e *type_ptr)
{
  errno_t rc = -1;
  int ind = -1;
  unsigned int i = 0;
  size_t str_size = 0;

  if((name == NULL) || (type_ptr == NULL))
     return 0;

  str_size = strlen(name);

  for (i = 0 ; i < NUM_SYSEVENT_TYPES ; ++i)
  {
      rc = strcmp_s(name, str_size, advSysEvent_type_table[i].name, &ind);
      ERR_CHK(rc);
      if((rc == EOK) && (!ind))
      {
          *type_ptr = advSysEvent_type_table[i].event;
          return 1;
      }
  }
  return 0;
}

static BOOL Advsec_getPartnerBasedURL(char *url)
{
    ANSC_STATUS ret = ANSC_STATUS_FAILURE;
    parameterValStruct_t    **valStructs = NULL;
    char dstComponent[64]="eRT.com.cisco.spvtg.ccsp.pam";
    char dstPath[64]="/com/cisco/spvtg/ccsp/pam";
    char *paramNames[]={PARTNER_REDIRECTORURL_PARAMNAME};
    int  valNum = 0;
    errno_t rc = -1;
    CcspTraceInfo(("Fetching the Redirector URL based on partnerID\n"));

    ret = CcspBaseIf_getParameterValues(
            bus_handle,
            dstComponent,
            dstPath,
            paramNames,
            1,
            &valNum,
            &valStructs);

    if(CCSP_Message_Bus_OK != ret)
    {
         CcspTraceError(("%s CcspBaseIf_getParameterValues %s error %lu\n", __FUNCTION__,paramNames[0],ret));
         free_parameterValStruct_t(bus_handle, valNum, valStructs);
         return false;
    }
    if(strlen(valStructs[0]->parameterValue) > 0)
    {
        /* CID 278549: Calling risky function */
        rc = strcpy_s(url, BUFFERSIZE_MAX, valStructs[0]->parameterValue);
        ERR_CHK(rc);
        CcspTraceInfo(("%s Returned URL for the partner = %s\n", __FUNCTION__, url));
        free_parameterValStruct_t(bus_handle, valNum, valStructs);
        return true;
    }
    else
    {
        CcspTraceError(("%s Empty URL, go with defaults\n", __FUNCTION__));
        free_parameterValStruct_t(bus_handle, valNum, valStructs);
        return false;
    }
}

static BOOL Is_Device_Finger_Print_Enabled()
{
    return (g_pAdvSecAgent->bEnable);
}

static BOOL Is_Device_Finger_Print_Enabled_Completed()
{
    FILE *file = NULL;
    if ((file = fopen(ADVSEC_INITIALIZED_FILE_PATH, "r")))
    {
        fclose(file);
        return 1;
    }
    return 0;
}

static BOOL Is_Agent_Initialization_Completed()
{
    FILE *file = NULL;
    if ((file = fopen(ADVSEC_INITIALIZED_FILE_PATH, "r")))
    {
        fclose(file);
        return 1;
    }
    return 0;
}

static void advsec_create_dir(char *path)
{
    int ret =0;
    /* CID 135545: Time of check time of use  */
    ret = mkdir(path, 0755);
    if (ret < 0 && errno != EEXIST)
    {
        CcspTraceError(("%s:Folder Not created. Error %d\n", __FUNCTION__,errno));
    }
}

static BOOL advsec_write_to_file(char *fpath, char *str)
{
    FILE *file = NULL;

    if ( !fpath || !str )
    {
        return 0;
    }

    if ((file = fopen(fpath, "w")))
    {
        fprintf(file,"%s",str);
        fclose(file);
        return 1;
    }
    return 0;
}

static BOOL advsec_read_from_file(char *fpath, char *str, int size)
{
    FILE *file = NULL;

    if ( !fpath || !str || size <= 1)
    {
        return 0;
    }

    if ((file = fopen(fpath, "r")))
    {
        size_t nread;
        CcspTraceDebug(("%s: size: %d\n", __FUNCTION__, size));
        nread = fread(str, 1, (size_t)(size - 1), file);
        str[nread] = '\0';
        fclose(file);
        return 1;
    }
    return 0;
}

ANSC_STATUS CosaGetSysCfgString(char* setting, char* pValue, PULONG pulSize )
{
    char buf[1024] = {0};
    errno_t rc = -1;

    if(ANSC_STATUS_SUCCESS == syscfg_get( NULL, setting, buf, sizeof(buf)))
    {
        rc = strcpy_s(pValue, *pulSize, buf);
        if(rc != EOK)
        {
            ERR_CHK(rc);
            return ANSC_STATUS_FAILURE;
        }
        *pulSize = AnscSizeOfString(pValue);
        return ANSC_STATUS_SUCCESS;
    }
    else
            return ANSC_STATUS_FAILURE;
}

ANSC_STATUS CosaSetSysCfgString( char* setting, char* pValue )
{
        if ((syscfg_set(NULL, setting, pValue) != 0))
        {
            CcspTraceError(("syscfg_set failed for [%s]\n", setting));
            return ANSC_STATUS_FAILURE;
        }
        else
        {
            if (syscfg_commit() != 0)
            {
                CcspTraceError(("syscfg_commit failed for [%s]\n", setting));
                return ANSC_STATUS_FAILURE;
            }

            return ANSC_STATUS_SUCCESS;
        }
}

static void Advsec_SetDefaultsUrl()
{
   /* CID 278549: Calling risky function */
   char out_val[BUFFERSIZE_MAX] = {'\0'};

   if( Advsec_getPartnerBasedURL(out_val) )
   {
       CosaSetSysCfgString(g_AdvSecDefaultEndpointURL, out_val);
       CcspTraceInfo(("%s : SysCfg SetDefault AdvSec EndPointURL from AdvsecRedirectorURL DataModel\n", __FUNCTION__));
   }
   else
   {
       CcspTraceError(("%s : Unable to retrieve Advsec EndPointUrl from Advsec_getPartnerBasedURL DataModel & DefaultEndpointURL SysCfg \n", __FUNCTION__));
   }
}

#ifdef WAN_FAILOVER_SUPPORTED
static void eventReceiveHandler(
    rbusHandle_t handle,
    rbusEvent_t const* event,
    rbusEventSubscription_t* subscription)
{
    (void)handle;
    (void)subscription;

    const char* eventName = event->name;
    rbusValue_t valBuff;
    valBuff = rbusObject_GetValue(event->data, NULL );
    if(!valBuff)
    {
        CcspTraceWarning(("AdvSecurityEventConsumer : FAILED , value is NULL\n"));
    }
    else
    {
        const char* newValue = rbusValue_GetString(valBuff, NULL);
        if ( strcmp(eventName,"Device.X_RDK_WanManager.CurrentActiveInterface") == 0 )
        {
            CcspTraceWarning(("AdvSecurityEventConsumer : New value of CurrentActiveInterface is = %s\n",newValue));
        }
    }
}
#endif

#ifdef NETWORK_INTELLIGENCE
static BOOL is_ni_enabled_and_activated(void)
{
    struct stat st;

    if (stat(ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH, &st) != 0)
    {
        return FALSE;
    }
    if (stat(ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH, &st) != 0)
    {
        return FALSE;
    }
    return TRUE;
}

/* Run cujo-ni-cli with a timeout. Returns TRUE only on exit status 0. */
static BOOL ni_cujo_cli_run(const char *json)
{
    pid_t pid;
    int status = 0;
    int waited_ms = 0;
    pid_t ret;

    pid = fork();
    if (pid < 0)
    {
        CcspTraceError(("%s: fork failed, errno=%d\n", __FUNCTION__, errno));
        return FALSE;
    }
    if (pid == 0)
    {
        execl(CUJONICLI_PATH, CUJONICLI_PATH, json, (char *)NULL);
        _exit(127);
    }

    while ((ret = waitpid(pid, &status, WNOHANG)) == 0)
    {
        if (waited_ms >= CUJONICLI_TIMEOUT_MS)
        {
            CcspTraceError(("%s: cujo-ni-cli timed out after %d ms, killing\n",
                __FUNCTION__, CUJONICLI_TIMEOUT_MS));
            if (kill(pid, SIGKILL) != 0)
            {
                CcspTraceError(("%s: kill failed, errno=%d\n", __FUNCTION__, errno));
            }
            while (waitpid(pid, &status, 0) < 0 && errno == EINTR) { }
            return FALSE;
        }
        usleep(CUJONICLI_POLL_US);
        waited_ms += CUJONICLI_POLL_US / 1000;
    }
    if (ret < 0)
    {
        CcspTraceError(("%s: waitpid failed, errno=%d\n", __FUNCTION__, errno));
        return FALSE;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
    {
        return FALSE;
    }
    return TRUE;
}

static BOOL ni_qosd_enable(BOOL enable)
{
    char json[128];
    int len;

    len = snprintf(json, sizeof(json), CUJONICLI_SET_QOSD_ENABLE_JSON, enable ? 1 : 0);
    if (len < 0 || (size_t)len >= sizeof(json))
    {
        CcspTraceError(("%s: failed to build cujo-ni-cli JSON, len=%d\n", __FUNCTION__, len));
        return FALSE;
    }
    if (!ni_cujo_cli_run(json))
    {
        CcspTraceError(("%s: cujo-ni-cli set_configs cujoniqos.daemon.enable=%d failed\n",
            __FUNCTION__, enable ? 1 : 0));
        return FALSE;
    }
    if (enable)
    {
        CcspTraceInfo(("%s: Network Intelligence resumed\n", __FUNCTION__));
        t2_event_d("SYS_INFO_CUJO_NI_resume", 1);
    }
    else
    {
        CcspTraceInfo(("%s: Network Intelligence paused\n", __FUNCTION__));
        t2_event_d("SYS_INFO_CUJO_NI_pause", 1);
    }
    return TRUE;
}

static void *ni_speedtest_handler(void *arg)
{
    int waitStatus = 0;
    BOOL timedOut;

    (void)arg;

    pthread_detach(pthread_self());

    pthread_mutex_lock(&ni_speedtest_mutex);
    if (!ni_qosd_enable(FALSE))
    {
        CcspTraceError(("%s: failed to pause Network Intelligence for speedtest\n", __FUNCTION__));
        ni_speedtest_thread_running = FALSE;
        pthread_mutex_unlock(&ni_speedtest_mutex);
        return NULL;
    }

    while (!ni_speedtest_wake_early && waitStatus != ETIMEDOUT)
    {
        waitStatus = pthread_cond_timedwait(&ni_speedtest_cond, &ni_speedtest_mutex, &ni_speedtest_timeout);
        if (waitStatus != 0 && waitStatus != ETIMEDOUT)
        {
            CcspTraceError(("%s: pthread_cond_timedwait failed, error=%d\n", __FUNCTION__, waitStatus));
            break;
        }
    }
    timedOut = (waitStatus == ETIMEDOUT);
    ni_speedtest_wake_early = FALSE;

    if (timedOut)
    {
        CcspTraceWarning(("%s: speedtest timeout expired, resuming Network Intelligence\n", __FUNCTION__));
        t2_event_d("IMP_CUJO_NI_SubscriberUnPauseTimeOut", 1);
    }
    if (!ni_qosd_enable(TRUE))
    {
        CcspTraceError(("%s: failed to resume Network Intelligence after speedtest\n", __FUNCTION__));
    }

    ni_speedtest_thread_running = FALSE;
    pthread_mutex_unlock(&ni_speedtest_mutex);

    return NULL;
}

static BOOL ni_speedtest_trigger(uint32_t timeout)
{
    struct timespec ni_resume_timeout;
    pthread_t tid;
    int err;

    if (clock_gettime(CLOCK_REALTIME, &ni_resume_timeout) != 0)
    {
        CcspTraceError(("%s: clock_gettime failed, errno=%d\n", __FUNCTION__, errno));
        return FALSE;
    }
    ni_resume_timeout.tv_sec += timeout;

    pthread_mutex_lock(&ni_speedtest_mutex);
    if (ni_speedtest_thread_running)
    {
        ni_speedtest_timeout = ni_resume_timeout;
        pthread_cond_signal(&ni_speedtest_cond);
        pthread_mutex_unlock(&ni_speedtest_mutex);
        CcspTraceInfo(("%s: Network Intelligence already paused for speedtest, refreshed timeout\n", __FUNCTION__));
        return TRUE;
    }

    ni_speedtest_timeout = ni_resume_timeout;

    ni_speedtest_wake_early = FALSE;
    ni_speedtest_thread_running = TRUE;

    err = pthread_create(&tid, NULL, ni_speedtest_handler, NULL);
    if (err != 0)
    {
        ni_speedtest_thread_running = FALSE;
        pthread_mutex_unlock(&ni_speedtest_mutex);
        CcspTraceError(("%s: failed to create speedtest timer thread, error=%d\n", __FUNCTION__, err));
        return FALSE;
    }
    pthread_mutex_unlock(&ni_speedtest_mutex);
    return TRUE;
}

static void ni_speedtest_complete(void)
{
    pthread_mutex_lock(&ni_speedtest_mutex);
    if (ni_speedtest_thread_running)
    {
        ni_speedtest_wake_early = TRUE;
        pthread_cond_signal(&ni_speedtest_cond);
    }
    pthread_mutex_unlock(&ni_speedtest_mutex);
}

static BOOL speedtestGetTimeout(uint32_t *timeout)
{
    rbusValue_t value = NULL;
    int ret;

    ret = rbus_get(rbus_handle, SPEEDTEST_TIMEOUT_DML, &value);
    if (ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("%s: rbus_get failed for %s, error=%d\n", __FUNCTION__, SPEEDTEST_TIMEOUT_DML, ret));
        if (value != NULL)
        {
            rbusValue_Release(value);
        }
        return FALSE;
    }

    *timeout = rbusValue_GetUInt32(value);
    rbusValue_Release(value);

    return TRUE;
}

STATIC void speedtestEventReceiveHandler(
    rbusHandle_t handle,
    rbusEvent_t const* event,
    rbusEventSubscription_t* subscription)
{
    rbusValue_t value;
    uint32_t status;
    uint32_t timeout;

    (void)handle;
    (void)subscription;

    value = rbusObject_GetValue(event->data, NULL);
    if (value == NULL)
    {
        CcspTraceError(("SpeedTest status event has no value\n"));
        return;
    }

    status = rbusValue_GetUInt32(value);
    CcspTraceInfo(("%s: speedtest status event received, status=%u\n", __FUNCTION__, status));

    if (!is_ni_enabled_and_activated())
    {
        CcspTraceInfo(("%s: Network Intelligence is disabled or not activated, skipping speedtest event\n", __FUNCTION__));
        return;
    }

    if (status == ST_TR181_STATUS_STARTING)
    {
        if (!speedtestGetTimeout(&timeout))
        {
            CcspTraceError(("%s: failed to get speedtest unpause timeout, Network Intelligence will not be paused\n", __FUNCTION__));
            return;
        }
        if (timeout == 0)
        {
            CcspTraceInfo(("%s: speedtest unpause timeout is 0, skipping Network Intelligence pause\n", __FUNCTION__));
            return;
        }
        if (!ni_speedtest_trigger(timeout))
        {
            CcspTraceError(("%s: Network Intelligence speedtest trigger failed, Network Intelligence will not be paused\n", __FUNCTION__));
        }
    }
    else if (status == ST_TR181_STATUS_COMPLETE)
    {
        ni_speedtest_complete();
    }
}
#endif

#if defined(WIFI_DATA_COLLECTION) || defined(NETWORK_INTELLIGENCE)
static int touch_file(const char *filepath)
{
    int fd;

    fd = open(filepath, O_CREAT | O_WRONLY, 0644);
    if (fd < 0) {
        return -1;
    }

    close(fd);
    return 0;
}
#endif

#ifdef WIFI_DATA_COLLECTION
static void wifiEventReceiveHandler(
    rbusHandle_t handle,
    rbusEvent_t const* event,
    rbusEventSubscription_t* subscription)
{
    (void)handle;
    (void)subscription;

    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    const char* eventName = event->name;
    rbusValue_t valBuff;
    valBuff = rbusObject_GetValue(event->data, NULL);
    if(!valBuff)
    {
        CcspTraceWarning(("AdvSecurityEventConsumer : FAILED, value is NULL\n"));
    }
    else
    {
        BOOL newValue = rbusValue_GetBoolean(valBuff);
        if ((strcmp(eventName, LEVL_DML) == 0))
        {
            CcspTraceWarning(("AdvSecurityEventConsumer : New value of WiFi Levl is %s\n", newValue ? "true" : "false"));
            if (g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable && !newValue)
            {
                CcspTraceWarning(("Disabling WifiDataCollection RFC\n"));
                returnStatus = CosaAdvWifiDataCollectionDeInit(g_pAdvSecAgent->pAdvWifiDataCollection_RFC);
                if (returnStatus != ANSC_STATUS_SUCCESS)
                {
                    CcspTraceError(("%s EXIT Error\n", __FUNCTION__));
                }
            }
        }
    }
}

BOOL Wifi_Get_Status(const char *pParamName)
{
   ANSC_STATUS ret = ANSC_STATUS_SUCCESS;
   char Value[128] = {0};
   errno_t      rc = -1;
   int ind         = -1;

   ret = Wifi_GetParameterValue(pParamName, Value, sizeof(Value));

   if (ret == ANSC_STATUS_SUCCESS)
   {
       if (Value[0] != '\0')
       {
           CcspTraceInfo(("%s: %s Status : %s\n", __FUNCTION__, pParamName, Value));
           rc = strcmp_s("true", strlen("true"), Value, &ind);
           ERR_CHK(rc);
           if((!ind) && (rc == EOK))
           {
             return TRUE;
           }
       }
   }
   return FALSE;
}

/* Get parameter value API */
ANSC_STATUS Wifi_GetParameterValue(const char *pParamName, char *pReturnVal, size_t retValSize)
{
    int                    ret = -1;
    rbusValue_t            value;
    rbusValueType_t        rbusValueType ;
    char                   *pStrVal            = NULL;

    /* rbus get parameter value */
    if(rbus_handle == NULL)
    {
        return ANSC_STATUS_FAILURE;
    }

    CcspTraceInfo(("%s Rbus Invoke\n", __FUNCTION__));
    /* Init rbus variable */
    rbusValue_Init(&value);

    /* Get the value of a single parameter */
    ret = rbus_get(rbus_handle, pParamName, &value);

    if(ret != RBUS_ERROR_SUCCESS )
    {
        CcspTraceError(("%s-%d Rbus Error code:%d\n", __FUNCTION__, __LINE__, ret));
        rbusValue_Release(value);
        return ANSC_STATUS_FAILURE;
    }

    rbusValueType = rbusValue_GetType(value);

    /* Update the parameter value */
    if(rbusValueType == RBUS_BOOLEAN)
    {
        if (rbusValue_GetBoolean(value)){
            pStrVal= "true";
        } else {
            pStrVal = "false";
        }
        strncpy( pReturnVal, pStrVal, retValSize - 1 );
        pReturnVal[retValSize - 1] = '\0';
    }
    else
    {
        pStrVal = rbusValue_ToString(value, NULL, 0);
        if (pStrVal)
        {
            strncpy( pReturnVal, pStrVal, retValSize - 1 );
            pReturnVal[retValSize - 1] = '\0';
            free(pStrVal);
            pStrVal = NULL;
        }
    }

    /* release rbus variable */
    rbusValue_Release(value);
    return ANSC_STATUS_SUCCESS;
}

/* Set parameter value API */
ANSC_STATUS Wifi_SetParameterValue(const char *paramName, bool bValue)
{
    int ret = -1;
    rbusValue_t value;

    /* rbus set parameter value */
    if(rbus_handle == NULL)
    {
        return ANSC_STATUS_FAILURE;
    }

    CcspTraceInfo(("%s Rbus Invoke\n", __FUNCTION__));
    /* Init rbus variable */
    rbusValue_Init(&value);
    rbusValue_SetBoolean(value, bValue);

    /* Set the value of a single parameter */
    ret = rbus_set(rbus_handle, paramName, value, NULL);
    if(ret != RBUS_ERROR_SUCCESS) {
        CcspTraceError(("%s-%d Rbus Error code:%d\n", __FUNCTION__, __LINE__, ret));
        rbusValue_Release(value);
        return ANSC_STATUS_FAILURE;
    }
    CcspTraceInfo(("%s: wifi rbus set[%s]:value:%d\n", __FUNCTION__, paramName, bValue));

    /* release rbus variable */
    rbusValue_Release(value);
    return ANSC_STATUS_SUCCESS;
}

#define WIFI_LEVL_ENABLE_RETRY_INTERVAL_SECS 1
#define WIFI_LEVL_ENABLE_MAX_UPTIME_SECS (5 * 60)

static pthread_mutex_t g_levlEnableMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_levlEnableCond = PTHREAD_COND_INITIALIZER;
static bool g_levlEnableThreadRunning = false;
static bool g_levlEnableStopRequested = false;

static void* levl_dml_enable_thread(void *arg)
{
    (void)arg;
    pthread_detach(pthread_self());

    while (1)
    {
        pthread_mutex_lock(&g_levlEnableMutex);
        bool stop = g_levlEnableStopRequested;
        pthread_mutex_unlock(&g_levlEnableMutex);
        if (stop)
        {
            CcspTraceInfo(("%s: stop requested\n", __FUNCTION__));
            break;
        }

        if (Wifi_Get_Status(LEVL_DML) == TRUE)
        {
            CcspTraceInfo(("%s: %s is enabled\n", __FUNCTION__, LEVL_DML));
            break;
        }

        if (Wifi_SetParameterValue(LEVL_DML, TRUE) != ANSC_STATUS_SUCCESS)
        {
            CcspTraceError(("%s: %s set failed\n", __FUNCTION__, LEVL_DML));
        }

        /* Do not retry once the system has been up for more than 5 minutes */
        struct sysinfo info = {0};
        if (sysinfo(&info) == 0 && info.uptime > WIFI_LEVL_ENABLE_MAX_UPTIME_SECS)
        {
            CcspTraceError(("%s: %s not enabled and uptime is %ld seconds, giving up\n",
                            __FUNCTION__, LEVL_DML, (long)info.uptime));
            break;
        }
        sleep(WIFI_LEVL_ENABLE_RETRY_INTERVAL_SECS);
    }

    pthread_mutex_lock(&g_levlEnableMutex);
    g_levlEnableThreadRunning = false;
    g_levlEnableStopRequested = false;
    pthread_cond_broadcast(&g_levlEnableCond);
    pthread_mutex_unlock(&g_levlEnableMutex);
    return NULL;
}

void CosaAdvWifiLevlEnableThreadStop(void)
{
    pthread_mutex_lock(&g_levlEnableMutex);
    if (!g_levlEnableThreadRunning)
    {
        pthread_mutex_unlock(&g_levlEnableMutex);
        return;
    }

    g_levlEnableStopRequested = true;
    while (g_levlEnableThreadRunning)
    {
        pthread_cond_wait(&g_levlEnableCond, &g_levlEnableMutex);
    }
    pthread_mutex_unlock(&g_levlEnableMutex);
    CcspTraceInfo(("%s: %s enable thread stopped\n", __FUNCTION__, LEVL_DML));
}

#define WIFI_LEVL_ENABLE_BLOCKING_WAIT_SECS 10

/* Blocking enable of Device.WiFi.Levl, used when the system has been up for a while */
static ANSC_STATUS levl_dml_enable_blocking(void)
{
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    int levl_init_count = 0;

    if (Wifi_Get_Status(LEVL_DML) == FALSE)
    {
        returnStatus = Wifi_SetParameterValue(LEVL_DML, TRUE);
        if (returnStatus != ANSC_STATUS_SUCCESS)
        {
            CcspTraceError(("%s:%d %s set failed\n", __FUNCTION__, __LINE__, LEVL_DML));
            return returnStatus;
        }
        sleep(1);
    }

    while (Wifi_Get_Status(LEVL_DML) == FALSE)
    {
        CcspTraceInfo(("%s:%d Waiting for levl_init to complete\n", __FUNCTION__, __LINE__));
        CcspTraceDebug(("%s:%d Levl_init wait time is %d seconds\n", __FUNCTION__, __LINE__, levl_init_count));
        sleep(1);
        levl_init_count++;

        if (levl_init_count == WIFI_LEVL_ENABLE_BLOCKING_WAIT_SECS)
        {
            CcspTraceError(("%s:%d %s is false even after setting to true\n", __FUNCTION__, __LINE__, LEVL_DML));
            return ANSC_STATUS_FAILURE;
        }
    }

    return returnStatus;
}

ANSC_STATUS CosaAdvWifiLevlDmlEnable(void)
{
    pthread_t tid;
    int err;
    struct sysinfo info = {0};

    /* Do not start the retry thread once the system has been up for more than 5 minutes */
    if (sysinfo(&info) == 0 && info.uptime > WIFI_LEVL_ENABLE_MAX_UPTIME_SECS)
    {
        CcspTraceInfo(("%s: uptime is %ld seconds, enabling %s in blocking mode\n",
                       __FUNCTION__, (long)info.uptime, LEVL_DML));
        return levl_dml_enable_blocking();
    }

    pthread_mutex_lock(&g_levlEnableMutex);
    /* A stop is in progress; wait for the old thread to exit */
    while (g_levlEnableThreadRunning && g_levlEnableStopRequested)
    {
        pthread_cond_wait(&g_levlEnableCond, &g_levlEnableMutex);
    }
    if (g_levlEnableThreadRunning)
    {
        pthread_mutex_unlock(&g_levlEnableMutex);
        return ANSC_STATUS_SUCCESS;
    }
    g_levlEnableThreadRunning = true;
    pthread_mutex_unlock(&g_levlEnableMutex);

    err = pthread_create(&tid, NULL, levl_dml_enable_thread, NULL);
    if (err != 0)
    {
        CcspTraceError(("%s: Failed to create %s enable thread\n", __FUNCTION__, LEVL_DML));
        pthread_mutex_lock(&g_levlEnableMutex);
        g_levlEnableThreadRunning = false;
        pthread_mutex_unlock(&g_levlEnableMutex);
        return ANSC_STATUS_FAILURE;
    }
    return ANSC_STATUS_SUCCESS;
}
#endif // WIFI_DATA_COLLECTION

ANSC_STATUS CosaAdvSecFetchSbConfig(char* paramName, char* pValue, ULONG* pUlSize, ULONG* puLong)
{
    if (paramName == NULL)
    {
        CcspTraceError(("%s: paramName is NULL\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    errno_t rc1 = -1, rc2 = -1;
    int ind1 = -1, ind2 = -1, i = 0, j = 0, paramLen = 0;
    cJSON *parameterObj = NULL;
    cJSON *json = NULL;
    char *data = NULL;
    char json_key[30] = {0};
    errno_t rc = -1;
    long file_length = 0;

    rc = v_secure_system("/usr/ccsp/advsec/start_adv_security.sh -getSafebroConfig");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
        CcspTraceError(("%s: fetch safebro config failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        return ANSC_STATUS_FAILURE;
    }

    FILE *file = fopen(SAFEBRO_CONFIG_FILE_PATH, "r");
    if(file == NULL){
        CcspTraceError(("%s: Error in opening the file.\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    fseek(file, 0, SEEK_END);
    file_length = ftell(file);
    if (file_length <= 0) {
        if (file_length < 0) {
            CcspTraceError(("%s: ftell failed\n", __FUNCTION__));
        } else {
            CcspTraceWarning(("SAFEBRO_CONFIG_FILE_PATH %s is empty\n", SAFEBRO_CONFIG_FILE_PATH));
        }
        fclose(file);
        return ANSC_STATUS_FAILURE;
    }
    CcspTraceDebug(("%s: File length: %ld\n", __FUNCTION__, file_length));

    fclose(file);

    data = (char *) malloc((size_t)(file_length + 1));
    if(data == NULL){
        CcspTraceError(("%s: malloc failed\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    if( !advsec_read_from_file(SAFEBRO_CONFIG_FILE_PATH, data, (int)(file_length + 1)) )
    {
        CcspTraceWarning(("Error in opening safebro config JSON file %s\n", SAFEBRO_CONFIG_FILE_PATH));
        /* CID 190454: Resource leak */
        free(data);
        data = NULL;
        return ANSC_STATUS_FAILURE;
    }
    else if ( strlen(data) != 0)
    {
        json = cJSON_Parse(data);
        free(data);
        data = NULL;
        if( !json )
        {
            CcspTraceWarning(("json file parser error %s:%d\n", __FUNCTION__,__LINE__));
            return ANSC_STATUS_FAILURE;
        }
        else
        {
            rc1 = strcmp_s("WhitelistMaxEntries", strlen("WhitelistMaxEntries"), paramName, &ind1);
            ERR_CHK(rc1);
            rc2 = strcmp_s("OtmDedupFqdn", strlen("OtmDedupFqdn"), paramName, &ind2);
            ERR_CHK(rc2);
            if( ((rc1 == EOK) && (!ind1)) || ((rc2 == EOK) && (!ind2)) )
            {
                paramLen = (int)strlen(paramName);
                for (i = 0, j = 0; i < paramLen && j < (int)sizeof(json_key) - 2; i++, j++)
                {
                    if(isupper(paramName[i]) && i != 0)
                    {
                        json_key[j] = '_';
                        j++;
                        json_key[j] = tolower(paramName[i]);
                    }
                    else
                    {
                        json_key[j] = paramName[i];
                    }
                }
                json_key[j] = '\0';
            }
            else
            {
                rc1 = strcpy_s(json_key, sizeof(json_key), paramName);
                if(rc1 != EOK)
                {
                    ERR_CHK(rc1);
                    cJSON_Delete(json);
                    return ANSC_STATUS_FAILURE;
                }
            }

            json_key[0]=tolower(json_key[0]);
            parameterObj = cJSON_GetObjectItem( json, json_key );
            if ( NULL != parameterObj)
            {
                if (parameterObj->valuestring)
                {
                    if (pValue == NULL || pUlSize == NULL)
                    {
                        cJSON_Delete(json);
                        return ANSC_STATUS_FAILURE;
                    }

                    rc1 = strcpy_s(pValue, *pUlSize, parameterObj->valuestring);
                    if(rc1 != EOK)
                    {
                        ERR_CHK(rc1);
                        cJSON_Delete(json);
                        return ANSC_STATUS_FAILURE;
                    }
                    *pUlSize = AnscSizeOfString(pValue);
                }
                else
                {
                    if (puLong == NULL)
                    {
                        cJSON_Delete(json);
                        return ANSC_STATUS_FAILURE;
                    }
                    *puLong = (unsigned long) parameterObj->valueint;
                }
            }
            else
            {
                CcspTraceWarning(("%s - parameterObj is NULL\n", __FUNCTION__ ));
                cJSON_Delete(json);
                return ANSC_STATUS_FAILURE;
            }
            cJSON_Delete(json);
        }
    }
    else
    {
        CcspTraceWarning(("SAFEBRO_CONFIG_FILE_PATH %s is empty\n", SAFEBRO_CONFIG_FILE_PATH));
        free(data);
        data = NULL;
        return ANSC_STATUS_FAILURE;
    }
    return ANSC_STATUS_SUCCESS;
}

VOID FreeCosaDmAgent(PCOSA_DATAMODEL_AGENT pMyObject)
{
    if (pMyObject)
    {
        if (pMyObject->pAdvSec)
        {
            if (pMyObject->pAdvSec->pSafeBrows) {
                AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSec->pSafeBrows);
                pMyObject->pAdvSec->pSafeBrows = NULL;
            }
            if (pMyObject->pAdvSec->pSoftFlowd) {
                AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSec->pSoftFlowd);
                pMyObject->pAdvSec->pSoftFlowd = NULL;
            }
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSec);
            pMyObject->pAdvSec = NULL;
        }
        if (pMyObject->pAdvPC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvPC);
            pMyObject->pAdvPC = NULL;
        }
        if (pMyObject->pPrivProt) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pPrivProt);
            pMyObject->pPrivProt = NULL;
        }
        if (pMyObject->pRabid) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pRabid);
            pMyObject->pRabid = NULL;
        }
        if (pMyObject->pAdvPC_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvPC_RFC);
            pMyObject->pAdvPC_RFC = NULL;
        }
        if (pMyObject->pPrivProt_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pPrivProt_RFC);
            pMyObject->pPrivProt_RFC = NULL;
        }
        if (pMyObject->pDFIcmpv6_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pDFIcmpv6_RFC);
            pMyObject->pDFIcmpv6_RFC = NULL;
        }
        if (pMyObject->pWSDiscoveryAnalysis_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pWSDiscoveryAnalysis_RFC);
            pMyObject->pWSDiscoveryAnalysis_RFC = NULL;
        }
        if (pMyObject->pAdvSecOTM_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecOTM_RFC);
            pMyObject->pAdvSecOTM_RFC = NULL;
        }
        if (pMyObject->pAdvSecUserSpace_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecUserSpace_RFC);
            pMyObject->pAdvSecUserSpace_RFC = NULL;
        }
        if (pMyObject->pLevl_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pLevl_RFC);
            pMyObject->pLevl_RFC = NULL;
        }
        if (pMyObject->pAdvSecAgent_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecAgent_RFC);
            pMyObject->pAdvSecAgent_RFC = NULL;
        }
        if (pMyObject->pAdvSecSafeBrowsing_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecSafeBrowsing_RFC);
            pMyObject->pAdvSecSafeBrowsing_RFC = NULL;
        }
        if (pMyObject->pAdvSecCujoTelemetryWiFiFP_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecCujoTelemetryWiFiFP_RFC);
            pMyObject->pAdvSecCujoTelemetryWiFiFP_RFC = NULL;
        }
        if (pMyObject->pAdvSecCujoTracer_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecCujoTracer_RFC);
            pMyObject->pAdvSecCujoTracer_RFC = NULL;
        }
        if (pMyObject->pAdvSecCujoTelemetry_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecCujoTelemetry_RFC);
            pMyObject->pAdvSecCujoTelemetry_RFC = NULL;
        }
        if (pMyObject->pAdvSecSATE_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecSATE_RFC);
            pMyObject->pAdvSecSATE_RFC = NULL;
        }
        if (pMyObject->pAdvSecTCPTrackerFilterDevices_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecTCPTrackerFilterDevices_RFC);
            pMyObject->pAdvSecTCPTrackerFilterDevices_RFC = NULL;
        }
        if (pMyObject->pAdvSecDoHBlocking_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecDoHBlocking_RFC);
            pMyObject->pAdvSecDoHBlocking_RFC = NULL;
        }
        if (pMyObject->pAdvSecDNSECHBlocking_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvSecDNSECHBlocking_RFC);
            pMyObject->pAdvSecDNSECHBlocking_RFC = NULL;
        }
        if (pMyObject->pDFMLO_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pDFMLO_RFC);
            pMyObject->pDFMLO_RFC = NULL;
        }
        if (pMyObject->pAdvNetworkIntelligence_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvNetworkIntelligence_RFC);
            pMyObject->pAdvNetworkIntelligence_RFC = NULL;
        }
        if (pMyObject->pNetworkIntelligence) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pNetworkIntelligence);
            pMyObject->pNetworkIntelligence = NULL;
        }
        if (pMyObject->pAdvWifiDataCollection_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pAdvWifiDataCollection_RFC);
            pMyObject->pAdvWifiDataCollection_RFC = NULL;
        }
        if (pMyObject->pRaptr_RFC) {
            AnscFreeMemory((ANSC_HANDLE)pMyObject->pRaptr_RFC);
            pMyObject->pRaptr_RFC = NULL;
        }
        AnscFreeMemory((ANSC_HANDLE)pMyObject);
        pMyObject = NULL;
    }
}

ANSC_HANDLE
CosaSecurityCreate
    (
        VOID
    )
{
	
	PCOSA_DATAMODEL_AGENT       pMyObject    = (PCOSA_DATAMODEL_AGENT)NULL;

    /*
     * We create object by first allocating memory for holding the variables and member functions.
     */
    pMyObject = (PCOSA_DATAMODEL_AGENT)AnscAllocateMemory(sizeof(COSA_DATAMODEL_AGENT));
    if ( !pMyObject )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSec = (PCOSA_DATAMODEL_ADVSEC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSEC));
    if ( !pMyObject->pAdvSec )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSec->pSafeBrows = (PCOSA_DATAMODEL_SB)AnscAllocateMemory(sizeof(COSA_DATAMODEL_SB));
    if ( !pMyObject->pAdvSec->pSafeBrows )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSec->pSoftFlowd = (PCOSA_DATAMODEL_SOFTFLOWD)AnscAllocateMemory(sizeof(COSA_DATAMODEL_SOFTFLOWD));
    if ( !pMyObject->pAdvSec->pSoftFlowd )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvPC = (PCOSA_DATAMODEL_ADVPARENTALCONTROL)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVPARENTALCONTROL));
    if ( !pMyObject->pAdvPC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pPrivProt = (PCOSA_DATAMODEL_PRIVACYPROTECTION)AnscAllocateMemory(sizeof(COSA_DATAMODEL_PRIVACYPROTECTION));
    if ( !pMyObject->pPrivProt )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pRabid = (PCOSA_DATAMODEL_RABID)AnscAllocateMemory(sizeof(COSA_DATAMODEL_RABID));
    if ( !pMyObject->pRabid )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvPC_RFC = (PCOSA_DATAMODEL_ADVPC_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVPC_RFC));
    if ( !pMyObject->pAdvPC_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pPrivProt_RFC = (PCOSA_DATAMODEL_PRIVACYPROTECTION_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_PRIVACYPROTECTION_RFC));
    if ( !pMyObject->pPrivProt_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pDFIcmpv6_RFC = (PCOSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC)
                                   AnscAllocateMemory(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTICMPv6_RFC));
    if ( !pMyObject->pDFIcmpv6_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pWSDiscoveryAnalysis_RFC = (PCOSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_WSDISCOVERYANALYSIS_RFC));
    if ( !pMyObject->pWSDiscoveryAnalysis_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecOTM_RFC = (PCOSA_DATAMODEL_ADVSECOTM_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECOTM_RFC));
    if ( !pMyObject->pAdvSecOTM_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecUserSpace_RFC = (PCOSA_DATAMODEL_ADVSECUSERSPACE_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECUSERSPACE_RFC));
    if ( !pMyObject->pAdvSecUserSpace_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pLevl_RFC = (PCOSA_DATAMODEL_LEVL_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_LEVL_RFC));
    if ( !pMyObject->pLevl_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecAgent_RFC = (PCOSA_DATAMODEL_ADVSECAGENT_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECAGENT_RFC));
    if ( !pMyObject->pAdvSecAgent_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecSafeBrowsing_RFC = (PCOSA_DATAMODEL_ADVSECSAFEBROWSING_RFC)
                                             AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECSAFEBROWSING_RFC));
    if ( !pMyObject->pAdvSecSafeBrowsing_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecCujoTelemetryWiFiFP_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC)
                                                    AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRYWIFIFP_RFC));
    if ( !pMyObject->pAdvSecCujoTelemetryWiFiFP_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecCujoTracer_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTRACER_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECCUJOTRACER_RFC));
    if ( !pMyObject->pAdvSecCujoTracer_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecCujoTelemetry_RFC = (PCOSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECCUJOTELEMETRY_RFC));
    if ( !pMyObject->pAdvSecCujoTelemetry_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecSATE_RFC = (PCOSA_DATAMODEL_ADVSECSATE_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECSATE_RFC));
    if ( !pMyObject->pAdvSecSATE_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecTCPTrackerFilterDevices_RFC = (PCOSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECTCPTRACKERFILTERDEVICES_RFC));
    if ( !pMyObject->pAdvSecTCPTrackerFilterDevices_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecDoHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDOHBLOCKING_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECDOHBLOCKING_RFC));
    if ( !pMyObject->pAdvSecDoHBlocking_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvSecDNSECHBlocking_RFC = (PCOSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECDNSECHBLOCKING_RFC));
    if ( !pMyObject->pAdvSecDNSECHBlocking_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pDFMLO_RFC = (PCOSA_DATAMODEL_DEVICEFINGERPRINTMLO_RFC)
                                              AnscAllocateMemory(sizeof(COSA_DATAMODEL_DEVICEFINGERPRINTMLO_RFC));
    if ( !pMyObject->pDFMLO_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvNetworkIntelligence_RFC = (PCOSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC)
                                                AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECNETWORKINTELLIGENCE_RFC));

    if ( !pMyObject->pAdvNetworkIntelligence_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pNetworkIntelligence = (PCOSA_DATAMODEL_NETWORKINTELLIGENCE)
                                                AnscAllocateMemory(sizeof(COSA_DATAMODEL_NETWORKINTELLIGENCE));

    if ( !pMyObject->pNetworkIntelligence )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pAdvWifiDataCollection_RFC = (PCOSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC)
                                                AnscAllocateMemory(sizeof(COSA_DATAMODEL_ADVSECWIFIDATACOLLECTION_RFC));
    if ( !pMyObject->pAdvWifiDataCollection_RFC )
    {
        goto mem_alloc_failure;
    }

    pMyObject->pRaptr_RFC = (PCOSA_DATAMODEL_RAPTR_RFC)AnscAllocateMemory(sizeof(COSA_DATAMODEL_RAPTR_RFC));
    if ( !pMyObject->pRaptr_RFC )
    {
        goto mem_alloc_failure;
    }

    if (syscfg_init() != 0) {
        CcspTraceError(("%s: syscfg_init error.\n", __FUNCTION__));
    }

    return  (ANSC_HANDLE)pMyObject;

mem_alloc_failure:
    CcspTraceError(("%s exit ERROR \n", __FUNCTION__));
    FreeCosaDmAgent(pMyObject);
    return (ANSC_HANDLE)NULL;
}


ANSC_STATUS
CosaSecurityInitialize
    (
        ANSC_HANDLE                 hThisObject
    )
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS             returnStatus        = ANSC_STATUS_SUCCESS;
    ULONG                   Value = 0;
    ULONG                   ValueSB = 0;
    ULONG                   ValueSF = 0;
    ULONG                   ValueAPC = 0;
    ULONG                   ValuePP = 0;
    ULONG                   ValueAPC_RFC = 0;
    ULONG                   ValuePP_RFC = 0;
    ULONG                   ValueDFIcmpv6_RFC = 0;
    ULONG                   ValueWSA_RFC = 0;
    ULONG                   ValueASOTM_RFC = 0;
    ULONG                   ValueASUSERSPACE_RFC = 0;
#ifdef NETWORK_INTELLIGENCE
    ULONG                   ValueNI_RFC = 0;
    ULONG                   ValueNIML_RFC = 0;
    ULONG                   ValueNIActivate = 0;
#endif // NETWORK_INTELLIGENCE
#ifdef WIFI_DATA_COLLECTION
    ULONG                   ValueASWIFIDCL_RFC = 0;
    ULONG                   ValueLEVL_RFC = 0;
#ifdef MLO_SUPPORTED
    ULONG                   ValueDFMLO_RFC = 0;
#endif // MLO_SUPPORTED
#endif // WIFI_DATA_COLLECTION
    ULONG                   ValueASAGENT_RFC = 0;
    ULONG                   ValueASSAFEBROWSING_RFC = 0;
    ULONG                   ValueASCUJOTELEMETRYWIFIFP_RFC = 0;
    ULONG                   ValueASCUJOTRACER_RFC = 0;
    ULONG                   ValueASCUJOTELEMETRY_RFC = 0;
    ULONG                   ValueASSATE_RFC = 0;
    ULONG                   ValueASTCPTrackerFilterDevices_RFC = 0;
    ULONG                   ValueASDoHBlocking_RFC = 0;
    ULONG                   ValueASDNSECHBlocking_RFC = 0;
    ULONG                   ValueRAPTR_RFC = 0;
    ULONG                   ValueRML = 0;
    ULONG                   ValueRMCS = 0;
    ULONG                   ValueRDCS = 0;

     /* Coverity Fix CID:78774,78899  OVERRUN*/
    char modelName[BUFFERSIZE_MAX]={'\0'};
    char firmwareVersion[64]={'\0'};
    char hardwareVersion[BUFFERSIZE_MAX]={'\0'};
    char deviceMac[64]={'\0'};
    char manufacturer[64]={'\0'};
    errno_t rc = -1;

    int ret = RBUS_ERROR_SUCCESS;

    ret = rbus_open(&rbus_handle, "AdvSecurityEventConsumer");
    if(ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("AdvSecurityEventConsumer: rbus_open failed: %d\n", ret));
        return ANSC_STATUS_FAILURE;
    }
#if !defined(_XER5_PRODUCT_REQ_) && !defined(_SCER11BEL_PRODUCT_REQ_) && !defined(_PLATFORM_BANANAPI_R4_) && !defined (PON_GATEWAY)
#if defined(_COSA_BCM_MIPS_)
    dpoe_mac_address_t tDpoe_Mac;
#else
    CMMGMT_CM_DHCP_INFO dhcpinfo;
#endif
#endif

    if ( platform_hal_PandMDBInit() == 0)
    {
        CcspTraceInfo(("CcspAdvSecurity: PandMDB initiated successfully\n"));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Failed to initiate DB\n"));
    }

#if !defined(_COSA_BCM_MIPS_) && !defined(_XER5_PRODUCT_REQ_) && !defined(_SCER11BEL_PRODUCT_REQ_) && !defined(_PLATFORM_BANANAPI_R4_) && !defined (PON_GATEWAY)
    if ( cm_hal_InitDB() == 0)
    {
        CcspTraceInfo(("CcspAdvSecurity: cm_hal DB initiated successfully\n"));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Failed to initiate cm_hal DB\n"));
    }
#endif

    if ( platform_hal_GetModelName(modelName) == 0)
    {
        CcspTraceInfo(("CcspAdvSecurity: modelName returned from hal:%s\n", modelName));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Unable to get ModelName\n"));
    }

    if ( platform_hal_GetFirmwareName(firmwareVersion, 64) == 0)
    {
        CcspTraceInfo(("CcspAdvSecurity: firmwareVersion returned from hal:%s\n", firmwareVersion));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Unable to get FirmwareName\n"));
    }

    if ( platform_hal_GetHardwareVersion(hardwareVersion) == 0)
    {
        CcspTraceInfo(("CcspAdvSecurity: HardwareVersion returned from hal:%s\n", hardwareVersion));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Unable to get HardwareVersion\n"));
    }

    if(strlen(CONFIG_VENDOR_NAME) > 0)
    {
        rc = strcpy_s(manufacturer, sizeof(manufacturer), CONFIG_VENDOR_NAME);
        if(rc != EOK)
        {
            ERR_CHK(rc);
        }
        CcspTraceInfo(("CcspAdvSecurity: Manufacturer Name is %s\n", manufacturer));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Unable to get Manufacturer Name\n"));
    }

#if defined(_COSA_BCM_MIPS_)
    if( dpoe_getOnuId(&tDpoe_Mac) == 0)
    {
        rc = sprintf_s(deviceMac, sizeof(deviceMac), "%02x:%02x:%02x:%02x:%02x:%02x",tDpoe_Mac.macAddress[0], tDpoe_Mac.macAddress[1],
        tDpoe_Mac.macAddress[2], tDpoe_Mac.macAddress[3], tDpoe_Mac.macAddress[4],tDpoe_Mac.macAddress[5]);
        if(rc < EOK)
        {
            ERR_CHK(rc);
            rbus_close(rbus_handle);
            sleep(30);
            exit(1);
        }
        CcspTraceInfo(("CcspAdvSecurity: deviceMac [%s]\n", deviceMac));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Unable to get MACAdress\n"));
        rbus_close(rbus_handle);
        sleep(30);
        exit(1);
    }
#elif defined(PON_GATEWAY)
    // For PON gateway, always use HAL API
    char deviceMACStr[32] = {0};
    rc = platform_hal_GetBaseMacAddress(deviceMACStr);
    if ( rc == 0 && deviceMACStr[0] != '\0' )
    {
        strcpy_s(deviceMac, sizeof(deviceMac), deviceMACStr);
        CcspTraceInfo(("CcspAdvSecurity: deviceMac [%s]\n", deviceMac));
    }
    else
    {
        CcspTraceError(("CcspAdvSecurity: Failed to get BaseMacAddress from HAL API\n"));
        rbus_close(rbus_handle);
        sleep(30);
        exit(1);
    }
#else
    char isEthEnabled[64]={'\0'};
    token_t  token;
    int  ind = -1;
    int fd = sysevent_open("127.0.0.1", SE_SERVER_WELL_KNOWN_PORT, SE_VERSION, "advsec", &token);
    if (fd < 0)
    {
        /* Coverity Fix CID : 125132,125510 PRINTF_ARGS */
        CcspTraceError(("CcspAdvSecurity: Failed to get sysevent fd %d\n", fd));
        /* CID 59050: Improper use of negative value */
        rbus_close(rbus_handle);
        exit(1);
    }

    char deviceMACValue[32] = { '\0' };
    int found = 0;
    
    if( 0 == syscfg_get( NULL, "eth_wan_enabled", isEthEnabled, sizeof(isEthEnabled)))
    {
        if(isEthEnabled[0] != '\0')
        {
           rc = strcmp_s(isEthEnabled, sizeof(isEthEnabled), "true", &ind);
           ERR_CHK(rc);
           if(((rc == EOK) && (ind == 0)) && sysevent_get(fd, token, "eth_wan_mac", deviceMACValue, sizeof(deviceMACValue)) == 0 && deviceMACValue[0] != '\0')
           {
               found = 1;
           }
        }
    }
    if(found == 1)
    {
        rc = strcpy_s(deviceMac, sizeof(deviceMac), deviceMACValue);
        if(rc != EOK)
        {
            ERR_CHK(rc);
            sysevent_close(fd, token);
            rbus_close(rbus_handle);
            sleep(30);
            exit(1);
        }
        CcspTraceInfo(("CcspAdvSecurity: deviceMac [%s]\n", deviceMac));
    }
#if !defined(_XER5_PRODUCT_REQ_) && !defined(_SCER11BEL_PRODUCT_REQ_) && !defined(_PLATFORM_BANANAPI_R4_)
    else if (cm_hal_GetDHCPInfo(&dhcpinfo) == 0 )
    {
          rc = strcmp_s(dhcpinfo.MACAddress, sizeof(dhcpinfo.MACAddress), ADVSEC_DEFAULT_CM_MAC, &ind);
          ERR_CHK(rc);
          if((rc == EOK) && (ind != 0))
          {
              rc = strcpy_s(deviceMac, sizeof(deviceMac), dhcpinfo.MACAddress);
              if(rc != EOK)
              {
                  ERR_CHK(rc);
                  sysevent_close(fd, token);
                  rbus_close(rbus_handle);
                  sleep(30);
                  exit(1);
              }
              CcspTraceInfo(("CcspAdvSecurity: deviceMac [%s]\n", deviceMac));
          }
          else
          {
              CcspTraceWarning(("CcspAdvSecurity: Unable to get MACAdress or HAL not ready\n"));
              sysevent_close(fd, token);
              rbus_close(rbus_handle);
              sleep(30);
              exit(1);
          }
    }
#endif
    else
    {
        CcspTraceWarning(("CcspAdvSecurity: Unable to get MACAdress or HAL not ready\n"));
        sysevent_close(fd, token);
        rbus_close(rbus_handle);
        sleep(30);
        exit(1);
    }
    /* close this session with syseventd */
    sysevent_close(fd, token);
#endif

    advsec_create_dir(ADVSEC_CONFIG_PARAMS_DIR_PATH);
    if ( ! (advsec_write_to_file(ADVSEC_CONFIG_PARAMS_MODEL_PATH,modelName) &&
        advsec_write_to_file(ADVSEC_CONFIG_PARAMS_MNCF_PATH,manufacturer) &&
        advsec_write_to_file(ADVSEC_CONFIG_PARAMS_FW_PATH,firmwareVersion) &&
        advsec_write_to_file(ADVSEC_CONFIG_PARAMS_HW_PATH,hardwareVersion) &&
        advsec_write_to_file(ADVSEC_CONFIG_PARAMS_CM_MAC_PATH,deviceMac)) )
    {
       CcspTraceError(("CcspAdvSecurity: advsec_write_to_file failed\n"));
    }

    CcspTraceInfo(("CcspAdvSecurity: advsec_webconfig_init \n"));
    advsec_webconfig_init();

    CosaGetSysCfgUlong(g_DeviceFingerPrintEnabled, &Value);
    CosaGetSysCfgUlong(g_AdvSecuritySBEnabled, &ValueSB);
    CosaGetSysCfgUlong(g_AdvSecuritySFEnabled, &ValueSF);
    CosaGetSysCfgUlong(g_AdvParentalControl, &ValueAPC);
    CosaGetSysCfgUlong(g_PrivacyProtection, &ValuePP);
    CosaGetSysCfgUlong(g_AdvParentalControlEnabled, &ValueAPC_RFC);
    CosaGetSysCfgUlong(g_PrivacyProtectionEnabled, &ValuePP_RFC);
    CosaGetSysCfgUlong(g_DeviceFingerPrintICMPv6Enabled, &ValueDFIcmpv6_RFC);
    CosaGetSysCfgUlong(g_WSDiscoveryAnalysisEnabled, &ValueWSA_RFC);
    CosaGetSysCfgUlong(g_AdvSecOTMEnabled, &ValueASOTM_RFC);
    CosaGetSysCfgUlong(g_AdvSecUserSpaceEnabled, &ValueASUSERSPACE_RFC);
#ifdef NETWORK_INTELLIGENCE
    CosaGetSysCfgUlong(g_AdvSecNetworkIntelligenceEnabled, &ValueNI_RFC);
    CosaGetSysCfgUlong(g_NetworkIntelligenceMemoryLimit, &ValueNIML_RFC);
    CosaGetSysCfgUlong(g_NetworkIntelligenceActivate, &ValueNIActivate);
#endif /* NETWORK_INTELLIGENCE */
#ifdef WIFI_DATA_COLLECTION
    CosaGetSysCfgUlong(g_AdvWifiDataCollection, &ValueASWIFIDCL_RFC);
    CosaGetSysCfgUlong(g_LevlEnabled, &ValueLEVL_RFC);
#ifdef MLO_SUPPORTED
    CosaGetSysCfgUlong(g_DFMLOEnabled, &ValueDFMLO_RFC);
#endif /* MLO_SUPPORTED */
#endif /* WIFI_DATA_COLLECTION */
    CosaGetSysCfgUlong(g_AdvSecAgentEnabled, &ValueASAGENT_RFC);
    CosaGetSysCfgUlong(g_AdvSecSafeBrowsingEnabled, &ValueASSAFEBROWSING_RFC);
    CosaGetSysCfgUlong(g_AdvSecCujoTelemetryWiFiFPEnabled, &ValueASCUJOTELEMETRYWIFIFP_RFC);
    CosaGetSysCfgUlong(g_AdvSecCujoTracerEnabled, &ValueASCUJOTRACER_RFC);
    CosaGetSysCfgUlong(g_AdvSecCujoTelemetryEnabled, &ValueASCUJOTELEMETRY_RFC);
    CosaGetSysCfgUlong(g_AdvSecSATEEnabled, &ValueASSATE_RFC);
    CosaGetSysCfgUlong(g_AdvSecTCPTrackerFilterDevicesEnabled, &ValueASTCPTrackerFilterDevices_RFC);
    CosaGetSysCfgUlong(g_AdvSecDoHBlockingEnabled, &ValueASDoHBlocking_RFC);
    CosaGetSysCfgUlong(g_AdvSecDNSECHBlockingEnabled, &ValueASDNSECHBlocking_RFC);
    CosaGetSysCfgUlong(g_RaptrEnabled, &ValueRAPTR_RFC);
    CosaGetSysCfgUlong(g_RabidMemoryLimit, &ValueRML);
    CosaGetSysCfgUlong(g_RabidMacCacheSize, &ValueRMCS);
    CosaGetSysCfgUlong(g_RabidDNSCacheSize, &ValueRDCS);

    g_pAdvSecAgent->bEnable = Value;
    g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = ValueSB;
    g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = ValueSF;
    g_pAdvSecAgent->pAdvPC->bEnable = ValueAPC;
    g_pAdvSecAgent->pPrivProt->bEnable = ValuePP;
    g_pAdvSecAgent->pAdvPC_RFC->bEnable = ValueAPC_RFC;
    g_pAdvSecAgent->pPrivProt_RFC->bEnable = ValuePP_RFC;
    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = ValueDFIcmpv6_RFC;
    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = ValueWSA_RFC;
    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = ValueASOTM_RFC;
    if (ValueASUSERSPACE_RFC == 0)
    {
        // Enable user-space feature
        returnStatus = CosaSetSysCfgUlong(g_AdvSecUserSpaceEnabled, 1);
        if (returnStatus != ANSC_STATUS_SUCCESS)
        {
            CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        }
        g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = TRUE;
        CcspTraceInfo(("AdvSecUserSpace_RFCEnable:TRUE\n"));
    }
    else
    {
        g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = ValueASUSERSPACE_RFC;
    }
#ifdef NETWORK_INTELLIGENCE
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = ValueNI_RFC;
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->uMemoryLimit = ValueNIML_RFC;
    g_pAdvSecAgent->pNetworkIntelligence->bActivate = ValueNIActivate;
#else
    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pNetworkIntelligence->bActivate = FALSE;
#endif
#ifdef WIFI_DATA_COLLECTION
    g_pAdvSecAgent->pLevl_RFC->bEnable = ValueLEVL_RFC;
#ifdef MLO_SUPPORTED
    g_pAdvSecAgent->pDFMLO_RFC->bEnable = ValueDFMLO_RFC;
    // If MLO RFC is enabled, ensure Levl RFC is also enabled
    if (g_pAdvSecAgent->pDFMLO_RFC->bEnable == TRUE)
    {
        if (g_pAdvSecAgent->pLevl_RFC->bEnable == FALSE)
        {
            returnStatus = CosaSetSysCfgUlong(g_LevlEnabled, 1);
            if (returnStatus != ANSC_STATUS_SUCCESS)
            {
                CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
            }
            g_pAdvSecAgent->pLevl_RFC->bEnable = TRUE;
            CcspTraceInfo(("Levl_RFCEnable:TRUE\n"));
        }
    }
#else
    g_pAdvSecAgent->pDFMLO_RFC->bEnable = FALSE;
#endif // MLO_SUPPORTED
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = ValueASWIFIDCL_RFC;

    // If Levl RFC is enabled, ensure that Wifi Data Collection is also enabled
    if (g_pAdvSecAgent->pLevl_RFC->bEnable == TRUE)
    {
        if (g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable == FALSE)
        {
            returnStatus = CosaSetSysCfgUlong(g_AdvWifiDataCollection, 1);
            if (returnStatus != ANSC_STATUS_SUCCESS)
            {
                CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
            }
            g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = TRUE;
            CcspTraceInfo(("AdvSecWifiDataCollection_RFCEnable:TRUE\n"));
        }
    }
#else
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = FALSE;
    g_pAdvSecAgent->pLevl_RFC->bEnable = FALSE;
#endif // WIFI_DATA_COLLECTION
    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = ValueASAGENT_RFC;
    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = ValueASSAFEBROWSING_RFC;
    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = ValueASCUJOTELEMETRYWIFIFP_RFC;
    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = ValueASCUJOTRACER_RFC;
    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = ValueASCUJOTELEMETRY_RFC;
    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = ValueASSATE_RFC;
    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = ValueASTCPTrackerFilterDevices_RFC;
    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = ValueASDoHBlocking_RFC;
    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = ValueASDNSECHBlocking_RFC;
    g_pAdvSecAgent->pRaptr_RFC->bEnable = ValueRAPTR_RFC;
    g_pAdvSecAgent->pRabid->uMemoryLimit = ValueRML;
    g_pAdvSecAgent->pRabid->uMacCacheSize = ValueRMCS;
    g_pAdvSecAgent->pRabid->uDNSCacheSize = ValueRDCS;

    Advsec_SetDefaultsUrl();

    if(Value == 1)
    {
        returnStatus = CosaAdvSecInit();
        if ( returnStatus != ANSC_STATUS_SUCCESS )
        {
            CcspTraceError(("%s EXIT Error\n", __FUNCTION__));
        }
    }
    else
    {
        CcspTraceWarning(("\nDevice_Finger_Printing_enabled:false\n"));
    }

    CosaAdvSecGetLoggingPeriod();
    CosaAdvSecGetLogLevel();
    CosaAdvSecGetLookupTimeout();
    rc = strcpy_s(prevWanIfname, sizeof(prevWanIfname), ADVSEC_PRIMARY_WAN_IF_NAME);
    ERR_CHK(rc);
    advsec_start_logger_thread();
    advsec_start_log_monitor_thread();
    advsec_handle_sysevent_async();

#ifdef WAN_FAILOVER_SUPPORTED
    ret = rbusEvent_Subscribe(rbus_handle, "Device.X_RDK_WanManager.CurrentActiveInterface", eventReceiveHandler, NULL, 0);
    if(ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("AdvSecurityEventConsumer: rbusEvent_Subscribe failed: %d\n", ret));
        return ANSC_STATUS_FAILURE;
    }
#endif
#ifdef WIFI_DATA_COLLECTION
    ret = rbusEvent_Subscribe(rbus_handle, LEVL_DML, wifiEventReceiveHandler, NULL, 0);
    if(ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("AdvSecurityEventConsumer: rbusEvent_Subscribe %s failed: %d\n", LEVL_DML, ret));
        return ANSC_STATUS_FAILURE;
    }
#endif
#ifdef NETWORK_INTELLIGENCE
    ret = rbusEvent_Subscribe(rbus_handle, SPEEDTEST_STATUS_DML, speedtestEventReceiveHandler, NULL, 0);
    if(ret != RBUS_ERROR_SUCCESS)
    {
        CcspTraceError(("AdvSecurityEventConsumer: rbusEvent_Subscribe %s failed: %d\n", SPEEDTEST_STATUS_DML, ret));
        return ANSC_STATUS_FAILURE;
    }
#endif
    return returnStatus;
}


ANSC_STATUS
CosaSecurityRemove
    (
        ANSC_HANDLE                 hThisObject
    )
{
    ANSC_STATUS                     returnStatus = ANSC_STATUS_SUCCESS;
    PCOSA_DATAMODEL_AGENT            pMyObject    = (PCOSA_DATAMODEL_AGENT)hThisObject;

    /* Remove self */
    FreeCosaDmAgent(pMyObject);
    rbus_close(rbus_handle);
    CcspTraceInfo(("%s EXIT \n", __FUNCTION__));

    return returnStatus;
}

ANSC_STATUS CosaGetSysCfgUlong(char* setting, ULONG* value)
{
    char buf[32] = {0};
    ANSC_STATUS         ret = ANSC_STATUS_SUCCESS;

    int sc_ret = syscfg_get( NULL, setting, buf, sizeof(buf));
    if(sc_ret == 0)
    {
        char *endptr = NULL;
        errno = 0;
        *value = strtoul(buf, &endptr, 10);
        if(errno != 0 || endptr == buf)
        {
            CcspTraceError(("syscfg_get: invalid numeric value for [%s]\n", setting));
            *value = 0;
        }
    }
    else
    {
        CcspTraceError(("syscfg_get failed for [%s]\n", setting));
        ret = ANSC_STATUS_FAILURE;
    }

    return ret;
}

ANSC_STATUS CosaSetSysCfgUlong(char* setting, ULONG value)
{
    ANSC_STATUS         ret = ANSC_STATUS_SUCCESS;
    char buf[32] = {0};
    errno_t rc = -1;

    rc = sprintf_s(buf, sizeof(buf), "%lu", value);
    if(rc < EOK)
    {
        ERR_CHK(rc);
        return ANSC_STATUS_FAILURE;
    }
    if(syscfg_set( NULL, setting, buf) != 0)
    {
        CcspTraceError(("syscfg_set failed for [%s]\n", setting));
        ret = ANSC_STATUS_FAILURE;
    }
    else
    {
        if (syscfg_commit() != 0)
        {
            CcspTraceError(("syscfg_commit failed\n"));
            ret = ANSC_STATUS_FAILURE;
        }
    }

    return ret;
}

#ifdef NETWORK_INTELLIGENCE
ANSC_STATUS CosaAdvSecNetworkIntelligenceInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecNetworkIntelligenceEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = TRUE;

    if(g_pAdvSecAgent->pNetworkIntelligence->bActivate)
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableNI_R &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
            CcspTraceError(("%s: -enableNI_R failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }
    else
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableNI &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
            CcspTraceError(("%s: -enableNI failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }

    CcspTraceInfo(("AdvSecNetworkIntelligenceRFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecNetworkIntelligenceDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecNetworkIntelligenceEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable = FALSE;

    if(g_pAdvSecAgent->pNetworkIntelligence->bActivate)
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableNI_R &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: disableNI_R failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }
    else
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableNI &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: disableNI failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }

    CcspTraceInfo(("AdvSecNetworkIntelligenceRFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaNetworkIntelligenceActivate(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_NetworkIntelligenceActivate, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pNetworkIntelligence->bActivate = TRUE;

    if (g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable)
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -activateNI_R &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: -activateNI_R failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
        CcspTraceInfo(("AdvSecNetworkIntelligenceActivate:TRUE\n"));
    }
    else
    {
        rc = touch_file(ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH);
        if(rc != 0)
        {
            CcspTraceWarning(("Failed to touch %s\n", ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH));
        }
        CcspTraceWarning(("%s: cannot activate NetworkIntelligence feature due to RFC is disabled\n", __FUNCTION__));
    }

    return returnStatus;
}

ANSC_STATUS CosaNetworkIntelligenceDeactivate(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_NetworkIntelligenceActivate, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pNetworkIntelligence->bActivate = FALSE;

    if (g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->bEnable)
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -deactivateNI_R &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: -deactivateNI_R failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }
    else
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -deactivateNI &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: -deactivateNI failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }

    CcspTraceInfo(("AdvSecNetworkIntelligenceActivate:FALSE\n"));
    return returnStatus;
}
#endif // NETWORK_INTELLIGENCE

#ifdef WIFI_DATA_COLLECTION
static bool g_wifiDataConsumerInited = false;
static pthread_mutex_t g_wifiDataConsumerMutex = PTHREAD_MUTEX_INITIALIZER;

ANSC_STATUS CosaAdvWifiDataConsumerInit(void)
{
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;

    pthread_mutex_lock(&g_wifiDataConsumerMutex);
    if (g_wifiDataConsumerInited)
    {
        CcspTraceInfo(("%s: wifi data consumer already initialized\n", __FUNCTION__));
    }
    else if (Wifi_Get_Status(LEVL_DML) != TRUE)
    {
        returnStatus = ANSC_STATUS_FAILURE;
        CcspTraceError(("%s: %s is not enabled, skipping wifi data collection init\n", __FUNCTION__, LEVL_DML));
    }
    else if (cujoagent_wifidatacollection_init(g_cujoagent_dcl) != 0)
    {
         returnStatus = ANSC_STATUS_FAILURE;
         CcspTraceError(("%s: failed to initialize wifi data collection\n", __FUNCTION__));
    }
    else
    {
         g_wifiDataConsumerInited = true;
         if (touch_file(ADVSEC_WIFIDCL_INIT_FILE_PATH) != 0)
         {
              CcspTraceWarning(("Failed to touch %s\n", ADVSEC_WIFIDCL_INIT_FILE_PATH));
         }
    }
    pthread_mutex_unlock(&g_wifiDataConsumerMutex);

    return returnStatus;
}

ANSC_STATUS CosaAdvWifiDataConsumerDeInit(void)
{
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;

    pthread_mutex_lock(&g_wifiDataConsumerMutex);
    if (!g_wifiDataConsumerInited)
    {
        CcspTraceInfo(("%s: wifi data consumer not initialized\n", __FUNCTION__));
    }
    else if (cujoagent_wifidatacollection_deinit(g_cujoagent_dcl, TRUE) != 0)
    {
         returnStatus = ANSC_STATUS_FAILURE;
         CcspTraceError(("%s: failed to deinitialize wifi data collection\n", __FUNCTION__));
    }
    else
    {
         g_wifiDataConsumerInited = false;
    }

    if (returnStatus == ANSC_STATUS_SUCCESS)
    {
        if (unlink(ADVSEC_WIFIDCL_INIT_FILE_PATH) != 0 && errno != ENOENT)
        {
            CcspTraceWarning(("Failed to remove %s: errno=%d\n", ADVSEC_WIFIDCL_INIT_FILE_PATH, errno));
        }
    }
    pthread_mutex_unlock(&g_wifiDataConsumerMutex);

    return returnStatus;
}

#define WIFI_INIT_DATA_READY_POLL_INTERVAL_SECS 15

static pthread_mutex_t g_wifiInitMonitorMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_wifiInitMonitorCond;
static pthread_once_t g_wifiInitMonitorOnce = PTHREAD_ONCE_INIT;
static bool g_wifiInitMonitorStarted = false;
static bool g_wifiInitMonitorStopRequested = false;

static void wifi_init_monitor_cond_init(void)
{
    pthread_condattr_t attr;

    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&g_wifiInitMonitorCond, &attr);
    pthread_condattr_destroy(&attr);
}

/* Waits for the init data file, initializes wifi data collection once and exits */
static void* wifi_init_data_ready_monitor_thread(void *arg)
{
    (void)arg;
    pthread_detach(pthread_self());

    while (1)
    {
        pthread_mutex_lock(&g_wifiInitMonitorMutex);
        bool stop = g_wifiInitMonitorStopRequested;
        pthread_mutex_unlock(&g_wifiInitMonitorMutex);
        if (stop)
        {
            CcspTraceInfo(("%s: stop requested\n", __FUNCTION__));
            break;
        }

        if (access(WIFI_INIT_DATA_READY_FILE, F_OK) == 0)
        {
            CcspTraceInfo(("%s: %s present, initializing wifi data consumer\n", __FUNCTION__, WIFI_INIT_DATA_READY_FILE));
            if (CosaAdvWifiDataConsumerInit() != ANSC_STATUS_SUCCESS)
            {
                CcspTraceError(("%s: wifi data consumer init failed\n", __FUNCTION__));
            }
            break;
        }

        pthread_mutex_lock(&g_wifiInitMonitorMutex);
        if (!g_wifiInitMonitorStopRequested)
        {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_sec += WIFI_INIT_DATA_READY_POLL_INTERVAL_SECS;
            pthread_cond_timedwait(&g_wifiInitMonitorCond, &g_wifiInitMonitorMutex, &ts);
        }
        pthread_mutex_unlock(&g_wifiInitMonitorMutex);
    }

    pthread_mutex_lock(&g_wifiInitMonitorMutex);
    g_wifiInitMonitorStarted = false;
    g_wifiInitMonitorStopRequested = false;
    pthread_cond_broadcast(&g_wifiInitMonitorCond);
    pthread_mutex_unlock(&g_wifiInitMonitorMutex);
    return NULL;
}

void CosaAdvWifiInitDataReadyMonitorStop(void)
{
    pthread_once(&g_wifiInitMonitorOnce, wifi_init_monitor_cond_init);

    pthread_mutex_lock(&g_wifiInitMonitorMutex);
    if (!g_wifiInitMonitorStarted)
    {
        pthread_mutex_unlock(&g_wifiInitMonitorMutex);
        return;
    }

    g_wifiInitMonitorStopRequested = true;
    pthread_cond_broadcast(&g_wifiInitMonitorCond);
    while (g_wifiInitMonitorStarted)
    {
        pthread_cond_wait(&g_wifiInitMonitorCond, &g_wifiInitMonitorMutex);
    }
    pthread_mutex_unlock(&g_wifiInitMonitorMutex);
    CcspTraceInfo(("%s: monitor thread stopped\n", __FUNCTION__));
}

ANSC_STATUS CosaAdvWifiInitDataReadyMonitorStart(void)
{
    pthread_t tid;
    int err;

    pthread_once(&g_wifiInitMonitorOnce, wifi_init_monitor_cond_init);

    pthread_mutex_lock(&g_wifiInitMonitorMutex);
    /* A stop is in progress; wait for the old thread to exit */
    while (g_wifiInitMonitorStarted && g_wifiInitMonitorStopRequested)
    {
        pthread_cond_wait(&g_wifiInitMonitorCond, &g_wifiInitMonitorMutex);
    }
    if (g_wifiInitMonitorStarted)
    {
        pthread_mutex_unlock(&g_wifiInitMonitorMutex);
        return ANSC_STATUS_SUCCESS;
    }
    g_wifiInitMonitorStarted = true;
    pthread_mutex_unlock(&g_wifiInitMonitorMutex);

    err = pthread_create(&tid, NULL, wifi_init_data_ready_monitor_thread, NULL);
    if (err != 0)
    {
        CcspTraceError(("%s: Failed to create monitor thread\n", __FUNCTION__));
        pthread_mutex_lock(&g_wifiInitMonitorMutex);
        g_wifiInitMonitorStarted = false;
        pthread_mutex_unlock(&g_wifiInitMonitorMutex);
        return ANSC_STATUS_FAILURE;
    }
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS CosaAdvWifiDataCollectionInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    if (access(WIFI_INIT_DATA_READY_FILE, F_OK) != 0)
    {
        CcspTraceError(("%s:%d %s not present\n", __FUNCTION__, __LINE__, WIFI_INIT_DATA_READY_FILE));
        return ANSC_STATUS_FAILURE;
    }

    if (Wifi_Get_Status(LEVL_DML) == FALSE)
    {
        CcspTraceError(("%s:%d %s is not enabled\n", __FUNCTION__, __LINE__, LEVL_DML));
        return ANSC_STATUS_FAILURE;
    }

    returnStatus = CosaAdvWifiDataConsumerInit();
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        return returnStatus;
    }

    returnStatus = CosaSetSysCfgUlong(g_AdvWifiDataCollection, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = TRUE;
    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableWifiDCL &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
        CcspTraceError(("%s: -enableWifiDCL failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }
    CcspTraceWarning(("AdvSecWifiDataCollection_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvWifiDataCollectionDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvWifiDataCollection, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }
    CosaAdvWifiInitDataReadyMonitorStop();
    returnStatus = CosaAdvWifiDataConsumerDeInit();
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        return returnStatus;
    }
    g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = FALSE;
    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableWifiDCL &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
        CcspTraceError(("%s: -disableWifiDCL failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }
    CcspTraceWarning(("AdvSecWifiDataCollection_RFCEnable:FALSE\n"));
    return returnStatus;
}
#endif

ANSC_STATUS CosaAdvSecInit()
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;
#ifdef WIFI_DATA_COLLECTION
    if (g_pAdvSecAgent->pLevl_RFC->bEnable == TRUE)
    {
        // Enable Device.WiFi.Levl if disabled
        if (Wifi_Get_Status(LEVL_DML) == FALSE)
        {
            CosaAdvWifiLevlDmlEnable();
        }
    }
    if (g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable == TRUE)
    {
        CosaAdvWifiInitDataReadyMonitorStart();
    }
#endif
    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enable &");
    if(ret !=0)
    {
         CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
    }

    g_pAdvSecAgent->bEnable = TRUE;
    returnStatus = CosaSetSysCfgUlong(g_DeviceFingerPrintEnabled, 1);
    return returnStatus;
}

ANSC_STATUS CosaAdvSecDeInit()
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;
#ifdef WIFI_DATA_COLLECTION
    if (g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable == 1)
    {
        CosaAdvWifiInitDataReadyMonitorStop();

        returnStatus = CosaAdvWifiDataConsumerDeInit();
        if (returnStatus != ANSC_STATUS_SUCCESS)
        {
            CcspTraceWarning(("%s: failed to deinitialize wifi data collection\n", __FUNCTION__));
        }
    }
#endif
    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disable &");
    if(ret !=0)
    {
          CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
    }

    g_pAdvSecAgent->bEnable = FALSE;

    returnStatus = CosaSetSysCfgUlong(g_DeviceFingerPrintEnabled, 0);
    return returnStatus;
}

static void *advsec_logger_th(void *arg)
{
    UNREFERENCED_PARAMETER(arg);
    ULONG remaining_time;
    int ret = 0;
    pthread_mutex_lock(&logMutex);
    remaining_time = g_pAdvSecAgent->ulLoggingPeriod;
    pthread_mutex_unlock(&logMutex);
    while(1)
    {
        if ( WaitForLoggerTimeout(60 * ADVSEC_MIN_LOG_TIMEOUT) )
        {
            remaining_time = remaining_time - ADVSEC_MIN_LOG_TIMEOUT;

            if ( remaining_time < ADVSEC_MIN_LOG_TIMEOUT && remaining_time != 0 )
            {
                if ( WaitForLoggerTimeout(60 * remaining_time) )
                {
                    remaining_time = 0;
                }
                else
                {
                    pthread_mutex_lock(&logMutex);
                    remaining_time = g_pAdvSecAgent->ulLoggingPeriod;
                    pthread_mutex_unlock(&logMutex);
                }
            }

            if ( remaining_time == 0 )
            {
                pthread_mutex_lock(&logMutex);
                remaining_time = g_pAdvSecAgent->ulLoggingPeriod;
                pthread_mutex_unlock(&logMutex);

                ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/advsec_log_fp_status.sh check_status &");
                if(ret != 0)
                {
                    CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
                }
            }

            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/advsec_cpu_mem_recovery.sh &");
            if(ret !=0)
            {
                CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }
        }
        else
        {
            pthread_mutex_lock(&logMutex);
            remaining_time = g_pAdvSecAgent->ulLoggingPeriod;
            pthread_mutex_unlock(&logMutex);
        }
    }
    return NULL;
}

static void advsec_start_logger_thread(void)
{
    int err;
    pthread_t logger_thread;

    if (!Is_Device_Finger_Print_Enabled())
    {
       CcspTraceWarning(("%s: DeviceFingerPrintEnabled:%d is not enabled!\n",__FUNCTION__, Is_Device_Finger_Print_Enabled()));
    }
    else
    {
      CcspTraceWarning(("%s: DeviceFingerPrintEnabled:%d is enabled, start the logger thread\n",__FUNCTION__, Is_Device_Finger_Print_Enabled()));
      err = pthread_create(&logger_thread, NULL, advsec_logger_th, NULL);
      if(0 != err)
      {
          CcspTraceError(("%s: create logger thread error!\n", __FUNCTION__));
      }
    }
}

/* Generic log rotation function using logrotate binary */
void rotate_log_file(const char *log_file, const char *log_name, const char *config_file)
{
    struct stat st;
    int result;

    if (stat(log_file, &st) != 0)
    {
        return;
    }

    if (st.st_size < ADVSEC_AGENT_LOG_MAX_SIZE)
    {
        return;
    }

    CcspTraceInfo(("%s log reached %ld bytes, calling logrotate...\n", log_name, st.st_size));

    result = v_secure_system("%s %s",
                             LOGROTATE_BINARY, config_file);
    if (result != 0)
    {
        CcspTraceError(("Logrotate failed with return code: %d\n", result));
    }
    else
    {
        CcspTraceInfo(("Logrotate completed successfully\n"));
    }
}

/* Log rotation function for agent.txt */
void rotate_agent_log(void)
{
    rotate_log_file(ADVSEC_AGENT_LOG_FILE, "Advsec Agent", ADVSEC_AGENT_LOGROTATE_CONF);
}

#ifdef NETWORK_INTELLIGENCE
/* Log rotation function for cujo-ni.txt */
void rotate_ni_log(void)
{
    rotate_log_file(ADVSEC_NI_LOG_FILE, "Network Intelligence", ADVSEC_NI_LOGROTATE_CONF);
}
#endif

/* Callback function for agent.txt libev stat watcher */
void agent_log_stat_cb(EV_P_ ev_stat *w, int revents)
{
    (void)loop;
    (void)revents;

    if (w->attr.st_nlink)
    {
        rotate_agent_log();
    }
}

#ifdef NETWORK_INTELLIGENCE
/* Callback function for cujo-ni.txt libev stat watcher */
void ni_log_stat_cb(EV_P_ ev_stat *w, int revents)
{
    (void)loop;
    (void)revents;

    if (w->attr.st_nlink)
    {
        rotate_ni_log();
    }
}
#endif

/* Thread function to run libev event loop for log monitoring */
void* advsec_log_monitor_thread(void* arg)
{
    (void)arg;

    struct ev_loop *loop = NULL;
    static ev_stat agent_stat_watcher;
#ifdef NETWORK_INTELLIGENCE
    static ev_stat ni_stat_watcher;
#endif

    CcspTraceDebug(("Starting log monitor thread\n"));

    loop = ev_loop_new(0);
    if (!loop)
    {
        CcspTraceError(("Failed to create libev event loop\n"));
        return NULL;
    }

    /* Monitor agent.txt */
    ev_stat_init(&agent_stat_watcher, agent_log_stat_cb, ADVSEC_AGENT_LOG_FILE, ADVSEC_LOG_MONITOR_INTERVAL);
    ev_stat_start(loop, &agent_stat_watcher);
    CcspTraceInfo(("Advsec Agent log monitoring started on %s\n", ADVSEC_AGENT_LOG_FILE));

#ifdef NETWORK_INTELLIGENCE
    /* Monitor cujo-ni.txt - file may not exist yet, libev handles this safely */
    ev_stat_init(&ni_stat_watcher, ni_log_stat_cb, ADVSEC_NI_LOG_FILE, ADVSEC_LOG_MONITOR_INTERVAL);
    ev_stat_start(loop, &ni_stat_watcher);
    CcspTraceInfo(("Network Intelligence log monitoring started on %s\n", ADVSEC_NI_LOG_FILE));
#endif

    ev_run(loop, 0);
    ev_loop_destroy(loop);
    return NULL;
}

static void advsec_start_log_monitor_thread(void)
{
    int err;
    pthread_t log_monitor_tid;

    err = pthread_create(&log_monitor_tid, NULL, advsec_log_monitor_thread, NULL);
    if (err != 0)
    {
        CcspTraceError(("%s: Failed to create log monitor thread\n", __FUNCTION__));
    }
    else
    {
        pthread_detach(log_monitor_tid);
        CcspTraceDebug(("%s: Log monitor thread created successfully\n", __FUNCTION__));
    }
}

ANSC_STATUS CosaAdvSecStartFeatures(advsec_feature_type type)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret =0;

    if (Is_Device_Finger_Print_Enabled() && !Is_Device_Finger_Print_Enabled_Completed())
    {
       CcspTraceWarning(("%s Device finger print is enabled but not completed yet!\n",__FUNCTION__));
       return ANSC_STATUS_FAILURE;
    }

    if(type == ADVSEC_SAFEBROWSING)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySBEnabled, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
        g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = TRUE;
    }

    if(type == ADVSEC_SOFTFLOWD)
    {
	returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySFEnabled, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
 	g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = TRUE;
    }

    if(type == ADVSEC_ALL)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySBEnabled, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
        g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = TRUE;

        returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySFEnabled, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
        g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = TRUE;
        g_pAdvSecAgent->pAdvSec->bEnable = TRUE;
    }

    g_pAdvSecAgent->bEnable = TRUE;

    switch (type)
    {
        case ADVSEC_SAFEBROWSING:
        if(Is_Device_Finger_Print_Enabled())
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -start sb null &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enable sb null &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        break;

        case ADVSEC_SOFTFLOWD:
        if(Is_Device_Finger_Print_Enabled())
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -start null sf &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enable null sf &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        break;

        case ADVSEC_ALL:
        if(Is_Device_Finger_Print_Enabled())
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -start sb sf &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enable sb sf &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        break;

        default:
            return ANSC_STATUS_FAILURE;
        break;
    }

    return returnStatus;
}

ANSC_STATUS CosaAdvSecStopFeatures(advsec_feature_type type)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret =0;
 
    if(type == ADVSEC_SAFEBROWSING)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySBEnabled, 0);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
        g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = FALSE;
    }

    if(type == ADVSEC_SOFTFLOWD)
    {
	returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySFEnabled, 0);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
	g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = FALSE;
    }

    if(type == ADVSEC_ALL)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySBEnabled, 0);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
        g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable = FALSE;

        returnStatus = CosaSetSysCfgUlong(g_AdvSecuritySFEnabled, 0);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;
        g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable = FALSE;
        g_pAdvSecAgent->pAdvSec->bEnable = FALSE;
    }

    switch (type)
    {
        case ADVSEC_SAFEBROWSING:
        if(Is_Device_Finger_Print_Enabled())
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -stop sb null &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disable &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

         }
        break;

        case ADVSEC_SOFTFLOWD:
        if(Is_Device_Finger_Print_Enabled())
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -stop null sf &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disable &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        break;
        case ADVSEC_ALL:
        if(Is_Device_Finger_Print_Enabled())
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -stop sb sf &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else
        {
            ret = v_secure_system( TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disable &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }

        break;

        default:
            return returnStatus;
        break;
    }
    return returnStatus;
}

ANSC_STATUS CosaStartAdvParentalControl(BOOL update_status)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;

    if (!Is_Agent_Initialization_Completed())
    {
       CcspTraceWarning(("%s Agent is not initialized yet!\n",__FUNCTION__));
       return ANSC_STATUS_FAILURE;
    }

    if (update_status)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvParentalControl, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;

        g_pAdvSecAgent->pAdvPC->bEnable = TRUE;
    }
    
    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -startAdvPC &");
    if(ret !=0)
    {
         CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
    }


    return returnStatus;
}

ANSC_STATUS CosaStopAdvParentalControl(BOOL update_status)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;

    if (!Is_Agent_Initialization_Completed())
    {
       CcspTraceWarning(("%s Agent is not initialized yet!\n",__FUNCTION__));
       return ANSC_STATUS_FAILURE;
    }

    if (update_status)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvParentalControl, 0);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;

        g_pAdvSecAgent->pAdvPC->bEnable = FALSE;
    }
    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -stopAdvPC &");
    if(ret !=0)
    {
         CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
    }


    return returnStatus;
}

ANSC_STATUS CosaStartPrivacyProtection(BOOL update_status)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;

    if (!Is_Agent_Initialization_Completed())
    {
       CcspTraceWarning(("%s Agent is not initialized yet!\n",__FUNCTION__));
       return ANSC_STATUS_FAILURE;
    }

    if (update_status)
    {
        returnStatus = CosaSetSysCfgUlong(g_PrivacyProtection, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;

        g_pAdvSecAgent->pPrivProt->bEnable = TRUE;
    }
    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -startPrivProt &");
    if(ret !=0)
    {
          CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
    }


    return returnStatus;
}

ANSC_STATUS CosaStopPrivacyProtection(BOOL update_status)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;

    if (!Is_Agent_Initialization_Completed())
    {
       CcspTraceWarning(("%s Agent is not initialized yet!\n",__FUNCTION__));
       return ANSC_STATUS_FAILURE;
    }

    if (update_status)
    {
        returnStatus = CosaSetSysCfgUlong(g_PrivacyProtection, 0);
        if (ANSC_STATUS_SUCCESS != returnStatus)
            return returnStatus;

        g_pAdvSecAgent->pPrivProt->bEnable = FALSE;
    }
    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -stopPrivProt &");
    if(ret !=0)
    {
         CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
    }

    return returnStatus;
}

static ANSC_STATUS advsec_update_feature_status(char *syscfg , BOOL new_val, BOOL *curr_val)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;

    if ( new_val != *curr_val )
    {
         returnStatus = CosaSetSysCfgUlong(syscfg, new_val);
         if ( returnStatus == ANSC_STATUS_SUCCESS )
             *curr_val = new_val;
    }

    return returnStatus;
}

int advsec_webconfig_handle_blob(advsecurityparam_t *feature)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;
    CcspTraceInfo(("Entering %s\n", __FUNCTION__));

    if ( feature->fingerprint_enable == g_pAdvSecAgent->bEnable && ! g_pAdvSecAgent->bEnable )
        return ADVSEC_FAILURE;

    returnStatus = advsec_update_feature_status(g_AdvSecuritySBEnabled, feature->safebrowsing_enable, &g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable);
    if ( returnStatus != ANSC_STATUS_SUCCESS )
         return SYSCFG_FAILURE;

    returnStatus = advsec_update_feature_status(g_AdvSecuritySFEnabled, feature->softflowd_enable, &g_pAdvSecAgent->pAdvSec->pSoftFlowd->bEnable);
    if ( returnStatus != ANSC_STATUS_SUCCESS )
         return SYSCFG_FAILURE;

    returnStatus = advsec_update_feature_status(g_AdvParentalControl, feature->parental_control_activate, &g_pAdvSecAgent->pAdvPC->bEnable);
    if ( returnStatus != ANSC_STATUS_SUCCESS )
         return SYSCFG_FAILURE;

    returnStatus = advsec_update_feature_status(g_PrivacyProtection, feature->privacy_protection_activate, &g_pAdvSecAgent->pPrivProt->bEnable);
    if ( returnStatus != ANSC_STATUS_SUCCESS )
         return SYSCFG_FAILURE;

    if ( feature->fingerprint_enable != g_pAdvSecAgent->bEnable )
    {
        if ( feature->fingerprint_enable )
            returnStatus = CosaAdvSecInit();
        else
            returnStatus = CosaAdvSecDeInit();

        if ( returnStatus != ANSC_STATUS_SUCCESS )
            return SYSCFG_FAILURE;
    }
    else
    {
        ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -configure_features &");
        if(ret != 0)
        {
            CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
        }
    }

    CcspTraceInfo(("Done %s\n", __FUNCTION__));
    return BLOB_EXEC_SUCCESS;
}

#ifdef NETWORK_INTELLIGENCE
int ni_webconfig_handle_blob(networkintelligenceparam_t *feature)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;

    CcspTraceInfo(("Entering %s\n", __FUNCTION__));

    if ( g_pAdvSecAgent == NULL || g_pAdvSecAgent->pNetworkIntelligence == NULL ||
         g_pAdvSecAgent->pAdvNetworkIntelligence_RFC == NULL )
    {
        CcspTraceError(("%s: NetworkIntelligence datamodel is not initialized\n", __FUNCTION__));
        return ADVSEC_FAILURE;
    }

    if ( feature->network_intelligence_activate == g_pAdvSecAgent->pNetworkIntelligence->bActivate )
    {
        CcspTraceInfo(("%s: NetworkIntelligence activate already set to %d\n",
            __FUNCTION__, feature->network_intelligence_activate));
        return BLOB_EXEC_SUCCESS;
    }

    if ( feature->network_intelligence_activate )
        returnStatus = CosaNetworkIntelligenceActivate(g_pAdvSecAgent->pNetworkIntelligence);
    else
        returnStatus = CosaNetworkIntelligenceDeactivate(g_pAdvSecAgent->pNetworkIntelligence);

    if ( returnStatus != ANSC_STATUS_SUCCESS )
        return SYSCFG_FAILURE;

    CcspTraceInfo(("Done %s\n", __FUNCTION__));
    return BLOB_EXEC_SUCCESS;
}
#endif // NETWORK_INTELLIGENCE

ANSC_STATUS CosaAdvSecGetLoggingPeriod()
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    ULONG value = ADVSEC_DEFAULT_LOG_TIMEOUT;
    returnStatus = CosaGetSysCfgUlong(g_DeviceFingerPrintLogginPeriod, &value);

    /* CID 135645: Data race condition */
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        pthread_mutex_lock(&logMutex);
        g_pAdvSecAgent->ulLoggingPeriod = value;
        pthread_mutex_unlock(&logMutex);
    }
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSetLoggingPeriod(ULONG value)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    returnStatus = CosaSetSysCfgUlong(g_DeviceFingerPrintLogginPeriod, value);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        pthread_mutex_lock(&logMutex);
        g_pAdvSecAgent->ulLoggingPeriod = value;
        logReady = TRUE;
        pthread_cond_signal(&logCond);
        pthread_mutex_unlock(&logMutex);
    }
    return returnStatus;
}

ANSC_STATUS CosaAdvSecGetLogLevel()
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    ULONG value = ADVSEC_LogLevel_WARN;
    returnStatus = CosaGetSysCfgUlong(g_DeviceFingerPrintLogLevel, &value);
    g_pAdvSecAgent->ulLogLevel = value;
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSetLogLevel(ULONG value)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;

    returnStatus = CosaSetSysCfgUlong(g_DeviceFingerPrintLogLevel, value);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        g_pAdvSecAgent->ulLogLevel = value;
        ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -agentloglevel %lu &", value);
        if(ret !=0)
        {
            CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
        }
        CcspTraceInfo(("CosaAdvSecSetLogLevel: success\n"));
    }
    else
    {
        CcspTraceError(("CosaAdvSecSetLogLevel: failed\n"));
    }
    return returnStatus;
}

ANSC_STATUS CosaAdvSecGetLookupTimeout()
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    ULONG value = ADVSEC_DEFAULT_LOOKUP_TIMEOUT;
    returnStatus = CosaGetSysCfgUlong(g_AdvSecurityLookupTimeout, &value);
    g_pAdvSecAgent->pAdvSec->pSafeBrows->ulLookupTimeout = value;
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSetCustomURL(char* pString)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    returnStatus = CosaSetSysCfgString(g_AdvSecCustomEndpointURL, pString);
    return returnStatus;
}

ANSC_STATUS CosaAdvSecGetCustomURL(char* pValue, PULONG pUlSize)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    returnStatus = CosaGetSysCfgString(g_AdvSecCustomEndpointURL, pValue, pUlSize);
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSetLookupTimeout(ULONG value)
{
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    int ret = 0;
    returnStatus = CosaSetSysCfgUlong(g_AdvSecurityLookupTimeout, value);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        g_pAdvSecAgent->pAdvSec->pSafeBrows->ulLookupTimeout = value;
        if (g_pAdvSecAgent->pAdvSec->pSafeBrows->bEnable == TRUE)
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -start sb null &");
            if(ret !=0)
            {
                 CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
    }
    else
    {
        CcspTraceError(("CosaAdvSecSetLookupTimeout: failed\n"));
    }
    return returnStatus;
}

ULONG CosaAdvSecGetLookupTimeoutExceededCount()
{
    ULONG lcount = 0;
    FILE *fp;
    char buf[COMMAND_MAX] = {0};

    fp = fopen(ADVSEC_LOOKUP_EXCEED_COUNT_FILE, "r");
    if ( fp != NULL)
    {
        if (fgets(buf, COMMAND_MAX, (FILE*)fp) != NULL)
        {
            char *endptr = NULL;
            errno = 0;
            unsigned long parsed = strtoul(buf, &endptr, 10);
            if (errno == 0 && endptr != buf)
            {
                lcount = (ULONG)parsed;
            }
        }
        fclose(fp);
    }

    return lcount;
}

static BOOL AdvsecSysEventHandlerStarted=FALSE;
static int sysevent_fd = 0;
static token_t sysEtoken;
static async_id_t async_id[4];

enum {SYS_EVENT_ERROR=-1, SYS_EVENT_OK, SYS_EVENT_TIMEOUT, SYS_EVENT_HANDLE_EXIT, SYS_EVENT_RECEIVED=0x10};

/*
 * Initialize sysevnt
 *   return 0 if success and -1 if failure.
 */
int advsec_sysevent_init(void)
{
    int rc;

    sysevent_fd = sysevent_open("127.0.0.1", SE_SERVER_WELL_KNOWN_PORT, SE_VERSION, "advsec", &sysEtoken);
    if (!sysevent_fd) {
        return(SYS_EVENT_ERROR);
    }

    /*you can register the event as you want*/

    //register bridge mode event
    sysevent_set_options(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_BRIDGE_MODE_EVENT, TUPLE_FLAG_EVENT);
    rc = sysevent_setnotification(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_BRIDGE_MODE_EVENT, &async_id[0]);
    if (rc) {
       return(SYS_EVENT_ERROR);
    }

    //register host to IP address
    sysevent_set_options(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_CLOUD_HOST_IP, TUPLE_FLAG_EVENT);
    rc = sysevent_setnotification(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_CLOUD_HOST_IP, &async_id[1]);
    if (rc) {
       return(SYS_EVENT_ERROR);
    }

    //register MAP-T config change event
    sysevent_set_options(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT, TUPLE_FLAG_EVENT);
    rc = sysevent_setnotification(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT, &async_id[2]);
    if (rc) {
       return(SYS_EVENT_ERROR);
    }

    //register Current Wan ifname change event
    sysevent_set_options(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_CURRENT_WAN_IFNAME_EVENT, TUPLE_FLAG_EVENT);
    rc = sysevent_setnotification(sysevent_fd, sysEtoken, ADVSEC_SYSEVENT_CURRENT_WAN_IFNAME_EVENT, &async_id[3]);
    if (rc) {
       return(SYS_EVENT_ERROR);
    }

    return(SYS_EVENT_OK);
}

/*
* Sysevent handler.
*/
void advsec_handle_sysevent_notification(char *event, char *val)
{
    enum advSysEvent_e type;
    int ret = 0;
    errno_t rc = -1;
    int ind    = -1;

    if(!event || !val)
        return;

    CcspTraceWarning(("CcspAdvSecurity: Received notification event:val %s:%s\n", event,val));

    if(get_advSysEvent_type_from_name(event, &type))
    {
        if(type == SYSEVENT_BRIDGE_MODE_EVENT)
        {
            BOOL updatePrevMode = FALSE;

            if((val[0] == '\0') || (val[1] != '\0'))
            {
                CcspTraceWarning(("CcspAdvSecurity: Invalid sysevent bridge_mode value '%s'\n", val));
                return;
            }

            rc = strcmp_s(prevBridgeMode, sizeof(prevBridgeMode), val, &ind);
            ERR_CHK(rc);
            if((rc == EOK) && (ind == 0))
            {
                CcspTraceInfo(("CcspAdvSecurity: sysevent bridge_mode unchanged '%s', no action needed\n", val));
                return;
            }
            
            if((val[0] == '0') && (val[1] == '\0'))
            {
                CcspTraceWarning(("CcspAdvSecurity: Received Bridge Mode Off\n"));
                ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enable &");
                if(ret !=0)
                {
                      CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
                }
                else
                {
                    updatePrevMode = TRUE;
                }

            }
            else if((val[0] == '2') && (val[1] == '\0'))
            {
                CcspTraceWarning(("CcspAdvSecurity: Received Bridge Mode On\n"));
                ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disable &");
                if(ret !=0)
                {
                      CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
                }
                else
                {
                    updatePrevMode = TRUE;
                }

            }
            else
            {
                updatePrevMode = TRUE;
            }

            if(updatePrevMode)
            {
                rc = strcpy_s(prevBridgeMode, sizeof(prevBridgeMode), val);
                ERR_CHK(rc);

            }
        }
        else if(type == SYSEVENT_CLOUD_HOST_IP)
        {
            char url[COMMAND_MAX];
            memset(url, 0, sizeof(url));

            if (advsec_read_from_file(ADVSEC_CLOUD_HOST,url, COMMAND_MAX))
            {
                char *host1 = NULL;
                char *host2 = NULL;
                char *port = NULL;
                char *ip = NULL;
                if ((host1 = strtok(url, ":")) != NULL)
                {
                    port = strtok(NULL, ":");

                    if ((host2 = strtok(val, ":")) != NULL)
                    {
                       ip = strtok(NULL, ":");
                    }

                    if ( port && ip && strcmp(host1,host2) == 0)
                    {
                        char ip_port[COMMAND_MAX];
                        memset(ip_port, 0, sizeof(ip_port));
                        /* CID 160362: Calling risky function */
                        rc = strcpy_s(ip_port,sizeof(ip_port),ip);
                        ERR_CHK(rc);
                        /*CID 162510: Copy into fixed size buffer */
                        rc = strcat_s(ip_port,sizeof(ip_port),":");
                        ERR_CHK(rc);
                        rc = strcat_s(ip_port,sizeof(ip_port),port);
                        ERR_CHK(rc);
                        CcspTraceWarning(("CcspAdvSecurity: cloud ip:port %s\n",ip_port));
                        if ( ! advsec_write_to_file(ADVSEC_CLOUD_IP,ip_port) )
                        {
                            CcspTraceError(("CcspAdvSecurity: advsec_write_to_file failed\n"));
                        }
                    }
                }
            }
        }
        else if(type == SYSEVENT_MAP_T_CONFIG_CHANGED_EVENT)
        {
            ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -restartAgent MAPTConfigChanged &");
            if(ret != 0)
            {
                  CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
            }

        }
        else if(type == SYSEVENT_CURRENT_WAN_IFNAME_EVENT)
        {
            if(*val)
            {
                rc = strcmp_s(val, sizeof(MAX_INTERFACE_SIZE), prevWanIfname, &ind);
                ERR_CHK(rc);
                if((rc == EOK) && (ind))
                {
                    ret = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -restartAgent WANIfnameChanged &");
                    if(ret != 0)
                    {
                          CcspTraceWarning(("Failure in executing command via v_secure_system. ret val: %d \n", ret));
                    }
                }
                rc = strcpy_s(prevWanIfname, sizeof(prevWanIfname), val);
                ERR_CHK(rc);
            }
        }
    }

    return;
}
/*
 * Listen sysevent notification message
 */
int advsec_sysvent_listener(void)
{
    int     ret = SYS_EVENT_TIMEOUT;
    struct  timeval;

    char name[COMMAND_MAX], val[256];
    int namelen = sizeof(name);
    int vallen	= sizeof(val);
    int err;
    async_id_t getnotification_asyncid;

    err = sysevent_getnotification(sysevent_fd, sysEtoken, name, &namelen,  val, &vallen, &getnotification_asyncid);
    if (err)
    {
        CcspTraceError(("sysevent_getnotification failed with error: %d\n", err));
    }
    else
    {
        advsec_handle_sysevent_notification(name,val);
	ret = SYS_EVENT_RECEIVED;
    }

    return ret;
}

/*
 * Close sysevent
 */
int advsec_sysvent_close(void)
{
    /* we are done with this notification, so unregister it using async_id provided earlier */
    sysevent_rmnotification(sysevent_fd, sysEtoken, async_id[0]);
    sysevent_rmnotification(sysevent_fd, sysEtoken, async_id[1]);
    sysevent_rmnotification(sysevent_fd, sysEtoken, async_id[2]);
    sysevent_rmnotification(sysevent_fd, sysEtoken, async_id[3]);

    /* close this session with syseventd */
    sysevent_close(sysevent_fd, sysEtoken);

    return (SYS_EVENT_OK);
}

/*
 * check the initialized sysevent status (happened or not happened),
 * if the event happened, call the functions registered for the events previously
 */
int advsec_check_sysevent_status(int fd, token_t token)
{
    UNREFERENCED_PARAMETER(fd);
    UNREFERENCED_PARAMETER(token);
    int  returnStatus = ANSC_STATUS_SUCCESS;

    return returnStatus;
}


/*
 * The sysevent handler thread.
 */
static void *advsec_sysevent_handler_th(void *arg)
{
    UNREFERENCED_PARAMETER(arg);
    int ret = SYS_EVENT_ERROR;

    while(SYS_EVENT_ERROR == advsec_sysevent_init())
    {
        CcspTraceError(("%s: sysevent init failed!\n", __FUNCTION__));
        sleep(1);
    }

    /*first check the events status*/
    /* CID 161160: Useless call */
    ANSC_STATUS ret_value  = advsec_check_sysevent_status(sysevent_fd, sysEtoken);
    if(ret_value == ANSC_STATUS_FAILURE)
    {
        CcspTraceWarning(("advsec_check_sysevent_status() failed \n"));
    }

    while(1)
    {
        ret = advsec_sysvent_listener();
        switch (ret)
        {
            case SYS_EVENT_RECEIVED:
                break;
            default :
                CcspTraceError(("The received event status is not expected!\n"));
                break;
        }

        if (SYS_EVENT_HANDLE_EXIT == ret) //end this event handling loop
            break;

        sleep(2);
    }

    advsec_sysvent_close();

    return NULL;
}


/*
 * Create a thread to handle the sysevent asynchronously
 */
void advsec_handle_sysevent_async(void)
{
    int err;
    pthread_t event_handle_thread;

    if(AdvsecSysEventHandlerStarted)
        return;
    else
        AdvsecSysEventHandlerStarted = TRUE;

    err = pthread_create(&event_handle_thread, NULL, advsec_sysevent_handler_th, NULL);
    if(0 != err)
    {
        CcspTraceError(("%s: create the event handle thread error!\n", __FUNCTION__));
    }
}

static BOOL WaitForLoggerTimeout(ULONG period)
{
    struct timespec _ts = {0};
    struct timespec _now = {0};
    int n;
    BOOL ret = TRUE;

    pthread_mutex_lock(&logMutex);

    clock_gettime(CLOCK_REALTIME, &_now);
    _ts.tv_sec = _now.tv_sec + period;
    while (!logReady)
    {
        n = pthread_cond_timedwait(&logCond, &logMutex, &_ts);
        if(n == ETIMEDOUT) {
            ret = TRUE;
            break;
        }
    }
    if (logReady)
    {
        logReady = FALSE;
        ret = FALSE;
    }

    pthread_mutex_unlock(&logMutex);
    return ret;
}


ANSC_STATUS CosaRabidSetMemoryLimit(ANSC_HANDLE hThisObject, ULONG uValue)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS                 returnStatus = ANSC_STATUS_SUCCESS;

    returnStatus = CosaSetSysCfgUlong(g_RabidMemoryLimit, uValue);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        g_pAdvSecAgent->pRabid->uMemoryLimit = uValue;
    }
    return returnStatus;
}

ANSC_STATUS CosaRabidSetMacCacheSize(ANSC_HANDLE hThisObject, ULONG uValue)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS                 returnStatus = ANSC_STATUS_SUCCESS;

    returnStatus = CosaSetSysCfgUlong(g_RabidMacCacheSize, uValue);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        g_pAdvSecAgent->pRabid->uMacCacheSize = uValue;
    }
    return returnStatus;
}

ANSC_STATUS CosaRabidSetDNSCacheSize(ANSC_HANDLE hThisObject, ULONG uValue)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS                 returnStatus = ANSC_STATUS_SUCCESS;

    returnStatus = CosaSetSysCfgUlong(g_RabidDNSCacheSize, uValue);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        g_pAdvSecAgent->pRabid->uDNSCacheSize = uValue;
    }
    return returnStatus;
}

ANSC_STATUS CosaNetworkIntelligenceSetMemoryLimit(ANSC_HANDLE hThisObject, ULONG uValue)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS                 returnStatus = ANSC_STATUS_SUCCESS;

#ifdef NETWORK_INTELLIGENCE
    returnStatus = CosaSetSysCfgUlong(g_NetworkIntelligenceMemoryLimit, uValue);
    if ( returnStatus == ANSC_STATUS_SUCCESS )
    {
        g_pAdvSecAgent->pAdvNetworkIntelligence_RFC->uMemoryLimit = uValue;
    }
#else
    UNREFERENCED_PARAMETER(uValue);
#endif
    return returnStatus;
}

ANSC_STATUS
CosaAdvPCInit
    (
             ANSC_HANDLE                 hThisObject
    )
{
    UNREFERENCED_PARAMETER(hThisObject);

    if (CosaSetSysCfgUlong (g_AdvParentalControlEnabled, 1))
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    g_pAdvSecAgent->pAdvPC_RFC->bEnable = TRUE;

    if(g_pAdvSecAgent->pAdvPC->bEnable)
    {
        CosaStartAdvParentalControl(FALSE);
    }

    CcspTraceWarning (("AdvPC_RFCEnable:TRUE\n"));
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS
CosaAdvPCDeInit
    (
             ANSC_HANDLE                 hThisObject
    )
{
    UNREFERENCED_PARAMETER(hThisObject);

    if (CosaSetSysCfgUlong (g_AdvParentalControlEnabled, 0))
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    g_pAdvSecAgent->pAdvPC_RFC->bEnable = FALSE;

    if (g_pAdvSecAgent->pAdvPC->bEnable)
    {
        CosaStopAdvParentalControl(FALSE);
    }

    CcspTraceWarning (("AdvPC_RFCEnable:FALSE\n"));
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS
CosaPrivacyProtectionInit
    (
             ANSC_HANDLE                 hThisObject
    )
{
    UNREFERENCED_PARAMETER(hThisObject);

    if (CosaSetSysCfgUlong (g_PrivacyProtectionEnabled, 1))
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    g_pAdvSecAgent->pPrivProt_RFC->bEnable = TRUE;

    if (g_pAdvSecAgent->pPrivProt->bEnable)
    {
        CosaStartPrivacyProtection(FALSE);
    }

    CcspTraceWarning (("AdTrackerBlockingRFCEnable:TRUE\n"));
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS
CosaPrivacyProtectionDeInit
    (
             ANSC_HANDLE                 hThisObject
    )
{
    UNREFERENCED_PARAMETER(hThisObject);

    if (CosaSetSysCfgUlong (g_PrivacyProtectionEnabled, 0))
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    g_pAdvSecAgent->pPrivProt_RFC->bEnable = FALSE;

    if (g_pAdvSecAgent->pPrivProt->bEnable)
    {
        CosaStopPrivacyProtection(FALSE);
    }

    CcspTraceWarning (("AdTrackerBlockingRFCEnable:FALSE\n"));
    return ANSC_STATUS_SUCCESS;
}

ANSC_STATUS CosaAdvDFIcmpv6Init(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_DeviceFingerPrintICMPv6Enabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableICMP6 &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvDFIcmpv6_RFCEnable:TRUE\n"));
    return returnStatus;
}


ANSC_STATUS CosaAdvDFIcmpv6DeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_DeviceFingerPrintICMPv6Enabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pDFIcmpv6_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableICMP6 &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvDFIcmpv6_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaWSDisInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;
    
    returnStatus = CosaSetSysCfgUlong(g_WSDiscoveryAnalysisEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = TRUE;
    
    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableWSDiscovery &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("WSDiscoveryAnalysis_RFCEnable:TRUE\n"));
    return returnStatus;
}


ANSC_STATUS CosaWSDisDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_WSDiscoveryAnalysisEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pWSDiscoveryAnalysis_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableWSDiscovery &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("WSDiscoveryAnalysis_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecOTMInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecOTMEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableOTM &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecOTM_RFCEnable:TRUE\n"));
    return returnStatus;
}


ANSC_STATUS CosaAdvSecOTMDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecOTMEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecOTM_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableOTM &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecOTM_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecUserSpaceInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecUserSpaceEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = TRUE;

    CcspTraceWarning (("AdvSecUserSpace_RFCEnable:TRUE\n"));
    return returnStatus;
}

/*
ANSC_STATUS CosaAdvSecUserSpaceDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecUserSpaceEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecUserSpace_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableUS &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecUserSpace_RFCEnable:FALSE\n"));
    return returnStatus;
}
*/

#ifdef WIFI_DATA_COLLECTION
ANSC_STATUS CosaLevlInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;
    bool wifidcl_inited = FALSE;

    if (access(WIFI_INIT_DATA_READY_FILE, F_OK) != 0)
    {
        CcspTraceError(("%s:%d %s not present\n", __FUNCTION__, __LINE__, WIFI_INIT_DATA_READY_FILE));
        return ANSC_STATUS_FAILURE;
    }

    // Enable Device.WiFi.Levl if disabled
    if (Wifi_Get_Status(LEVL_DML) == FALSE)
    {
        returnStatus = CosaAdvWifiLevlDmlEnable();
        if (returnStatus != ANSC_STATUS_SUCCESS)
        {
            return returnStatus;
        }
    }

    // Enable Device.DeviceInfo.X_RDKCENTRAL-COM_RFC.Feature.WifiDataCollection.Enable if disabled
    if (g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable == FALSE)
    {
        returnStatus = CosaSetSysCfgUlong(g_AdvWifiDataCollection, 1);
        if (ANSC_STATUS_SUCCESS != returnStatus)
        {
            CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
            return returnStatus;
        }

        g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable = TRUE;
        wifidcl_inited = TRUE;
        CcspTraceInfo(("AdvSecWifiDataCollection_RFCEnable:TRUE\n"));
    }

    returnStatus = CosaSetSysCfgUlong(g_LevlEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pLevl_RFC->bEnable = TRUE;
    if (wifidcl_inited)
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableLEVL_R &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }

    // Wifi data collection changed from disabled to enabled and Levl is already up
    if (wifidcl_inited)
    {
        returnStatus = CosaAdvWifiDataConsumerInit();
        if (ANSC_STATUS_SUCCESS != returnStatus)
        {
            CcspTraceError(("%s:%d CosaAdvWifiDataConsumerInit failed\n", __FUNCTION__, __LINE__));
            return returnStatus;
        }
    }

    CcspTraceInfo(("Levl_RFCEnable:TRUE\n"));
    return returnStatus;
}


ANSC_STATUS CosaLevlDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;
#ifdef MLO_SUPPORTED
    if (g_pAdvSecAgent->pDFMLO_RFC->bEnable == TRUE)
    {
        CcspTraceWarning(("%s: DeviceFingerPrintMLO RFC is enabled, skip disabling Levl RFC\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }
#endif /* MLO_SUPPORTED */
    bool wifidcl_deinited = FALSE;

    CosaAdvWifiLevlEnableThreadStop();

    // De-initialize wifidatacollection
    if (g_pAdvSecAgent->pAdvWifiDataCollection_RFC->bEnable == 1)
    {
        returnStatus = CosaAdvWifiDataCollectionDeInit(g_pAdvSecAgent->pAdvWifiDataCollection_RFC);
        if (returnStatus != ANSC_STATUS_SUCCESS)
        {
            CcspTraceError(("%s: wifidatacollection de-init error\n", __FUNCTION__));
            return returnStatus;
        }
        wifidcl_deinited = TRUE;
    }

    // Disable Device.WiFi.Levl if enabled
    if (Wifi_Get_Status(LEVL_DML) == TRUE)
    {
        returnStatus = Wifi_SetParameterValue(LEVL_DML, FALSE);
        if (returnStatus != ANSC_STATUS_SUCCESS)
        {
            CcspTraceError(("%s:%d %s set failed\n", __FUNCTION__, __LINE__, LEVL_DML));
            return returnStatus;
        }
        else
        {
            sleep(1);
        }
    }

    returnStatus = CosaSetSysCfgUlong(g_LevlEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pLevl_RFC->bEnable = FALSE;

    if (wifidcl_deinited)
    {
        rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableLEVL &");
        if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
        {
           CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
        }
    }

    CcspTraceInfo(("Levl_RFCEnable:FALSE\n"));
    return returnStatus;
}
#endif // WIFI_DATA_COLLECTION

ANSC_STATUS CosaAdvSecAgentInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecAgentEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableAGT &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecAgent_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecAgentDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecAgentEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecAgent_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableAGT &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecAgent_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSafeBrowsingInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecSafeBrowsingEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableSBRule &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecSafeBrowsing_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSafeBrowsingDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecSafeBrowsingEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecSafeBrowsing_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableSBRule &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecSafeBrowsing_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecCujoTelemetryWiFiFPInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecCujoTelemetryWiFiFPEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableCTW &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecCujoTelemetryWiFiFP_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecCujoTelemetryWiFiFPDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecCujoTelemetryWiFiFPEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecCujoTelemetryWiFiFP_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableCTW &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecCujoTelemetryWiFiFP_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecCujoTracerInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecCujoTracerEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableCT &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecCujoTracer_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecCujoTracerDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecCujoTracerEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecCujoTracer_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableCT &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecCujoTracer_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecCujoTelemetryInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecCujoTelemetryEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableCTD &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecCujoTelemetry_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecCujoTelemetryDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecCujoTelemetryEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecCujoTelemetry_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableCTD &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecCujoTelemetry_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSATEInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecSATEEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableSATE &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecSentryAtTheEdge_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecSATEDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecSATEEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecSATE_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableSATE &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecSentryAtTheEdge_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecTCPTrackerFilterDevicesInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecTCPTrackerFilterDevicesEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableTCPTrackerFilterDevices &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecTCPTrackerFilterDevices_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecTCPTrackerFilterDevicesDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecTCPTrackerFilterDevicesEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecTCPTrackerFilterDevices_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableTCPTrackerFilterDevices &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecTCPTrackerFilterDevices_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecDoHBlockingInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecDoHBlockingEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableDoHBlocking &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecDoHBlocking_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecDoHBlockingDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecDoHBlockingEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecDoHBlocking_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableDoHBlocking &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecDoHBlocking_RFCEnable:FALSE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecDNSECHBlockingInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecDNSECHBlockingEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = TRUE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableDNSECHBlocking &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecDNSECHBlocking_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecDNSECHBlockingDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_AdvSecDNSECHBlockingEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pAdvSecDNSECHBlocking_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableDNSECHBlocking &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
        CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceWarning (("AdvSecDNSECHBlocking_RFCEnable:FALSE\n"));
    return returnStatus;
}

#if defined(WIFI_DATA_COLLECTION) && defined(MLO_SUPPORTED)
ANSC_STATUS CosaAdvSecDFMLOInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    if (g_pAdvSecAgent->pLevl_RFC->bEnable == FALSE)
    {
        CcspTraceWarning(("%s: Levl RFC is disabled, skip enabling DeviceFingerPrintMLO RFC\n", __FUNCTION__));
        return ANSC_STATUS_FAILURE;
    }

    returnStatus = CosaSetSysCfgUlong(g_DFMLOEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pDFMLO_RFC->bEnable = TRUE;
    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -enableDFMLO_R &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
       CcspTraceError(("%s: enable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceInfo(("DeviceFingerPrintMLO_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecDFMLODeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;
    errno_t rc = -1;

    returnStatus = CosaSetSysCfgUlong(g_DFMLOEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pDFMLO_RFC->bEnable = FALSE;

    rc = v_secure_system(TEMP_DOWNLOAD_LOCATION"/usr/ccsp/advsec/start_adv_security.sh -disableDFMLO_R &");
    if (!WIFEXITED(rc) || WEXITSTATUS(rc) != 0)
    {
        CcspTraceError(("%s: disable failed rc = %d\n", __FUNCTION__, WEXITSTATUS(rc)));
    }

    CcspTraceInfo(("DeviceFingerPrintMLO_RFCEnable:FALSE\n"));
    return returnStatus;
}
#endif /* WIFI_DATA_COLLECTION && MLO_SUPPORTED */

ANSC_STATUS CosaAdvSecAgentRaptrInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;

    returnStatus = CosaSetSysCfgUlong(g_RaptrEnabled, 1);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pRaptr_RFC->bEnable = TRUE;

    CcspTraceWarning (("AdvSecAgentRaptr_RFCEnable:TRUE\n"));
    return returnStatus;
}

ANSC_STATUS CosaAdvSecAgentRaptrDeInit(ANSC_HANDLE hThisObject)
{
    UNREFERENCED_PARAMETER(hThisObject);
    ANSC_STATUS  returnStatus = ANSC_STATUS_SUCCESS;

    returnStatus = CosaSetSysCfgUlong(g_RaptrEnabled, 0);
    if (ANSC_STATUS_SUCCESS != returnStatus)
    {
        CcspTraceError(("%s: syscfg_set failure.\n", __FUNCTION__));
        return returnStatus;
    }

    g_pAdvSecAgent->pRaptr_RFC->bEnable = FALSE;

    CcspTraceWarning (("AdvSecAgentRaptr_RFCEnable:FALSE\n"));
    return returnStatus;
}
