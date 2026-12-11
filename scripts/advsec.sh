#!/bin/bash
##########################################################################
#
# Copyright 2018 Comcast Cable Communications Management, LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# SPDX-License-Identifier: Apache-2.0
##########################################################################
source /etc/device.properties
source /etc/log_timestamp.sh
source /usr/bin/cujo-agent-sh-env
source /lib/rdk/t2Shared_api.sh

export RUNTIME_DIR="/usr"

CUJO_AGENT="cujo-agent"
CUJO_AGENT_SH="cujo-agent --ctl"
CUJO_AGENT_LOG="CujoAgent"
CUJO_AGENT_USER_NAME="_cujo-agent"
CUJO_AGENT_STATUS="cujo-agent-status"
CUJO_AGENT_QOSD="cujo-qosd"
CUJO_AGENT_FPING="cujo-fpingdq"
CUJO_TWAMP_LIGHT="twamp-light-client"

export APPLIANCE_MODE="EMBEDDED"

export RW_DIR="/tmp"
export INFO_DIR="${RW_DIR}/advsec"
export CONFIG_DIR="${INFO_DIR}/config"
export ADVSEC_CONFIG_PARAMS_PATH="/tmp/advsec_config_params"

export DAEMONS_HIBERNATING=/tmp/advsec_daemons_hibernating
export SOFTFLOWD_ENABLE=/tmp/advsec_softflowd_enable
export SAFEBRO_ENABLE=/tmp/advsec_safebro_enable
export AGENT_HIBERNATION_PRINT=ADVSEC_AGENT_HIBERNATION_STATUS:
export ADV_PARENTAL_CONTROL_NUMBER_OF_ACTIVE_MACS_PRINT=ADV_PARENTAL_CONTROL_NUMBER_OF_ACTIVE_MACS:
export ADVSEC_INITIALIZING=/tmp/advsec_initializing
export ADVSEC_INITIALIZED=/tmp/advsec_initialized
export ADVSEC_ENABLE_REQUESTED=/tmp/advsec_enable_requested
export ADVSEC_AGENT_SHUTDOWN=/tmp/advsec_agent_shutdown
export ADVSEC_AGENT_SHUTDOWN_COMPLETE=/tmp/advsec_agent_shutdown_complete
export ADVSEC_DF_ENABLED_PATH=/tmp/advsec_df_enabled
export ADV_PARENTAL_CONTROL_PATH=/tmp/adv_parental_control
export PRIVACY_PROTECTION_PATH=/tmp/adv_privacy_protection
export ADVSEC_APPBLOCK_PATH=/tmp/advsec_appblocker_enabled
export ADVSEC_AGENT_LOG_PATH=/rdklogs/logs/agent.txt
export ADVSEC_LOOKUP_EXCEED_COUNT_FILE="/tmp/advsec_lkup_exceed_cnt"
export ADVSEC_CLOUD_IP=/tmp/advsec_cloud_ipv4
export ADVSEC_CLOUD_HOST=/tmp/advsec_cloud_host
export ADVSEC_ASSOC_SUCCESS=/tmp/advsec_assoc_success
export ADVSEC_IPSETLIST_CREATED=/tmp/advsec_ipsetlist_created
export ADVSEC_DEVICE_CERT=/tmp/cujo_cert.pem
export ADV_PARENTAL_CONTROL_ACTIVEMACSFILE=/tmp/activemacs
export ADVSEC_DF_ICMPv6_ENABLED_PATH=/tmp/advsec_df_icmpv6_enabled
export ADVSEC_WS_DISCOVERY_ENABLED_PATH=/tmp/advsec_ws_discovery_enabled
export ADVSEC_USERSPACE_ENABLED_PATH=/tmp/advsec_userspace_enabled
export ADVSEC_CUJOTRACER_ENABLED_PATH=/tmp/advsec_cujotracer_enabled
export ADVSEC_CUJOTELEMETRY_ENABLED_PATH=/tmp/advsec_cujotelemetry_enabled
export ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH=/tmp/advsec_networkintelligence_enabled
export ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH=/tmp/advsec_networkintelligence_activated
export ADVSEC_SATE_ENABLED_PATH=/tmp/advsec_sate_enabled
export ADVSEC_TCPTRACKER_FILTER_DEVICES_ENABLED_PATH=/tmp/advsec_tcptracker_filter_devices_enabled
export ADVSEC_DOH_BLOCKING_ENABLED_PATH=/tmp/advsec_doh_blocking_enabled
export ADVSEC_DNS_ECH_BLOCKING_ENABLED_PATH=/tmp/advsec_dns_ech_blocking_enabled
export ADVSEC_DFMLO_ENABLED_PATH=/tmp/advsec_dfmlo_enabled
export ADVSEC_WIFIDATACOLLECTION_ENABLED_PATH=/tmp/advsec_wifidatacollection_enabled
export ADVSEC_LEVL_ENABLED_PATH=/tmp/advsec_levl_enabled
export ADVSEC_AGENT_ENABLED_PATH=/tmp/advsec_agent_enabled
export ADVSEC_SAFEBROWSING_ENABLED_PATH=/tmp/advsec_safebrowsing_enabled
export ADVSEC_CUJOTELEMETRYWIFIFP_ENABLED_PATH=/tmp/advsec_cujotelemetrywififp_enabled
export ADVSEC_WIFIDCL_INIT_PATH=/tmp/advsec_wifidcl_init

export CUJO_AGENT_RULES_V4_PATH=/tmp/.cujo-agent-rules
export CUJO_AGENT_RULES_V6_PATH=/tmp/.cujo-agent-rules_v6

export DF_ENABLED=$(syscfg get Advsecurity_DeviceFingerPrint)
export ADVSEC_SB_ENABLED=$(syscfg get Advsecurity_SafeBrowsing)
export ADVSEC_SF_ENABLED=$(syscfg get Advsecurity_Softflowd)
export ADV_PC_ENABLED=$(syscfg get Adv_PCActivate)
export PRIVACY_PROTECTION_ENABLED=$(syscfg get Adv_PPActivate)
export ADV_PC_RFC_ENABLED=$(syscfg get Adv_PCRFCEnable)
export PRIVACY_PROTECTION_RFC_ENABLED=$(syscfg get Adv_PrivProtRFCEnable)
export DF_ICMPv6_RFC_ENABLED=$(syscfg get Adv_DFICMPv6RFCEnable)
export ADVSEC_OTM_RFC_ENABLED=$(syscfg get Adv_AdvSecOTMRFCEnable)
export ADVSEC_WS_DISCOVERY_RFC_ENABLED=$(syscfg get Adv_WSDisAnaRFCEnable)
export ADVSEC_CUJOTRACER_RFC_ENABLED=$(syscfg get Adv_AdvSecCujoTracerRFCEnable)
export ADVSEC_CUJOTELEMETRY_RFC_ENABLED=$(syscfg get Adv_AdvSecCujoTelemetryRFCEnable)
export ADVSEC_NETWORKINTELLIGENCE_RFC_ENABLED=$(syscfg get Adv_AdvSecNetworkIntelligenceRFCEnable)
export ADVSEC_NETWORKINTELLIGENCE_ACTIVATED=$(syscfg get Adv_AdvSecNetworkIntelligenceActivate)
export ADVSEC_SATE_RFC_ENABLED=$(syscfg get Adv_SATERFCEnable)
export ADVSEC_TCPTRACKER_FILTER_DEVICES_RFC_ENABLED=$(syscfg get Adv_TCPTrackerFilterDevicesRFCEnable)
export ADVSEC_DOH_BLOCKING_RFC_ENABLED=$(syscfg get Adv_DoHBlockingRFCEnable)
export ADVSEC_DNS_ECH_BLOCKING_RFC_ENABLED=$(syscfg get Adv_DNSECHBlockingRFCEnable)
export ADVSEC_DFMLO_RFC_ENABLED=$(syscfg get Adv_DFMLORFCEnable)
export ADVSEC_WIFIDATACOLLECTION_RFC_ENABLED=$(syscfg get Adv_WifiDataCollectionRFCEnable)
export ADVSEC_LEVL_RFC_ENABLED=$(syscfg get Adv_LevlRFCEnable)
export ADVSEC_AGENT_RFC_ENABLED=$(syscfg get Adv_AdvSecAgentRFCEnable)
export ADVSEC_SAFEBROWSING_RFC_ENABLED=$(syscfg get Adv_AdvSecSafeBrowsingRFCEnable)
export ADVSEC_CUJOTELEMETRYWIFIFP_RFC_ENABLED=$(syscfg get Adv_AdvSecCujoTelemetryWiFiFPRFCEnable)

export ADV_PARENTAL_CONTROL_ACTIVATED_LOG=ADVANCED_PARENTAL_CONTROL_ACTIVATED
export ADV_PARENTAL_CONTROL_DEACTIVATED_LOG=ADVANCED_PARENTAL_CONTROL_DEACTIVATED
export PRIVACY_PROTECTION_ACTIVATED_LOG=PRIVACY_PROTECTION_ACTIVATED
export PRIVACY_PROTECTION_DEACTIVATED_LOG=PRIVACY_PROTECTION_DEACTIVATED
export PRIVACY_PROTECTION_RFC_ENABLED_LOG=PRIVACY_PROTECTION_RFC_STATUS_ENABLED
export PRIVACY_PROTECTION_RFC_DISABLED_LOG=PRIVACY_PROTECTION_RFC_STATUS_DISABLED
export AGENT_RUNNING_AS_NON_ROOT_LOG=CUJO_AGENT_RUNNING_AS_NON_ROOT
export AGENT_RUNNING_AS_ROOT_LOG=CUJO_AGENT_RUNNING_AS_ROOT
export DF_ICMPv6_RFC_ENABLED_LOG=DeviceFingerPrintICMPv6.Enabled
export DF_ICMPv6_RFC_DISABLED_LOG=DeviceFingerPrintICMPv6.Disabled
export ADV_OTM_RFC_ENABLE_LOG=ADVANCE_SECURITY_OTM_ENABLED
export ADV_OTM_RFC_DISABLE_LOG=ADVANCE_SECURITY_OTM_DISABLED
export ADV_WS_DISCOVERY_RFC_ENABLE_LOG=ADVANCE_SECURITY_WS_DISCOVERY_ENABLED
export ADV_WS_DISCOVERY_RFC_DISABLE_LOG=ADVANCE_SECURITY_WS_DISCOVERY_DISABLED
export ADV_RAPTR_RFC_ENABLE_LOG=ADVANCE_SECURITY_RAPTR_ENABLED
export ADV_USERSPACE_RFC_ENABLE_LOG=ADVANCE_SECURITY_USERSPACE_ENABLED
export ADV_NETWORKINTELLIGENCE_RFC_ENABLE_LOG=ADVANCE_SECURITY_NETWORKINTELLIGENCE_ENABLED
export ADV_NETWORKINTELLIGENCE_RFC_DISABLE_LOG=ADVANCE_SECURITY_NETWORKINTELLIGENCE_DISABLED
export ADV_NETWORKINTELLIGENCE_ACTIVATE_LOG=ADVANCE_SECURITY_NETWORKINTELLIGENCE_ACTIVATED
export ADV_NETWORKINTELLIGENCE_DEACTIVATE_LOG=ADVANCE_SECURITY_NETWORKINTELLIGENCE_DEACTIVATED
export ADV_WIFIDATACOLLECTION_RFC_ENABLE_LOG=ADVANCE_SECURITY_WIFIDATACOLLECTION_ENABLED
export ADV_WIFIDATACOLLECTION_RFC_DISABLE_LOG=ADVANCE_SECURITY_WIFIDATACOLLECTION_DISABLED
export ADV_LEVL_RFC_ENABLE_LOG=ADVANCE_SECURITY_LEVL_ENABLED
export ADV_LEVL_RFC_DISABLE_LOG=ADVANCE_SECURITY_LEVL_DISABLED
export ADV_AGENT_RFC_ENABLE_LOG=ADVANCE_SECURITY_AGENT_ENABLED
export ADV_AGENT_RFC_DISABLE_LOG=ADVANCE_SECURITY_AGENT_DISABLED
export ADV_SAFEBROWSING_RFC_ENABLE_LOG=ADVANCE_SECURITY_SAFEBROWSING_IPTABLE_RULES_ENABLED
export ADV_SAFEBROWSING_RFC_DISABLE_LOG=ADVANCE_SECURITY_SAFEBROWSING_IPTABLE_RULES_DISABLED
export ADV_CUJOTELEMETRYWIFIFP_RFC_ENABLE_LOG=ADVANCE_SECURITY_CUJOTELEMETRYWIFIFP_ENABLED
export ADV_CUJOTELEMETRYWIFIFP_RFC_DISABLE_LOG=ADVANCE_SECURITY_CUJOTELEMETRYWIFIFP_DISABLED
export ADV_CUJOTRACER_RFC_ENABLE_LOG=ADVANCE_SECURITY_CUJOTRACER_ENABLED
export ADV_CUJOTRACER_RFC_DISABLE_LOG=ADVANCE_SECURITY_CUJOTRACER_DISABLED
export ADV_CUJOTELEMETRY_RFC_ENABLE_LOG=ADVANCE_SECURITY_CUJOTELEMETRY_ENABLED
export ADV_CUJOTELEMETRY_RFC_DISABLE_LOG=ADVANCE_SECURITY_CUJOTELEMETRY_DISABLED
export ADV_SATE_RFC_ENABLE_LOG=ADVANCE_SECURITY_SENTRY_AT_THE_EDGE_ENABLED
export ADV_SATE_RFC_DISABLE_LOG=ADVANCE_SECURITY_SENTRY_AT_THE_EDGE_DISABLED
export ADV_TCPTRACKER_FILTER_DEVICES_RFC_ENABLE_LOG=ADVANCE_SECURITY_TCPTRACKER_FILTER_DEVICES_ENABLED
export ADV_TCPTRACKER_FILTER_DEVICES_RFC_DISABLE_LOG=ADVANCE_SECURITY_TCPTRACKER_FILTER_DEVICES_DISABLED
export ADV_DOH_BLOCKING_RFC_ENABLE_LOG=ADVANCE_SECURITY_DOH_BLOCKING_ENABLED
export ADV_DOH_BLOCKING_RFC_DISABLE_LOG=ADVANCE_SECURITY_DOH_BLOCKING_DISABLED
export ADV_DNS_ECH_BLOCKING_RFC_ENABLE_LOG=ADVANCE_SECURITY_DNS_ECH_BLOCKING_ENABLED
export ADV_DNS_ECH_BLOCKING_RFC_DISABLE_LOG=ADVANCE_SECURITY_DNS_ECH_BLOCKING_DISABLED
export ADV_DFMLO_RFC_ENABLE_LOG=ADVANCE_SECURITY_DFMLO_ENABLED
export ADV_DFMLO_RFC_DISABLE_LOG=ADVANCE_SECURITY_DFMLO_DISABLED

export ADVSEC_SAFEBRO_SETTING="${RW_DIR}/safebro.json"

if [ "$MODEL_NUM" = "TG1682G" ] || [ "$MODEL_NUM" = "DPC3941" ] || [ "$MODEL_NUM" = "TG3482G" ] || [ "$MODEL_NUM" = "TG4482A" ]; then
    export CC_PLATFORM_TYPE="PUMA"
fi

advsec_is_agent_installed()
{
    if [ -e ${RUNTIME_DIR}/bin/launch-${CUJO_AGENT} ]; then
        echo "YES"
    else
        echo "NO"
    fi
}

advsec_is_bridge_mode()
{
    [ "$(syscfg get bridge_mode)" = "2" ]
}

advsec_start_agent()
{
    if advsec_is_bridge_mode; then
        echo_t "Device is in Bridge Mode, not starting ${CUJO_AGENT_LOG}" >> $ADVSEC_AGENT_LOG_PATH
        return 1
    fi
    ADV_AGENT_PID=$(advsec_is_alive ${CUJO_AGENT})
    if [ "${ADV_AGENT_PID}" = "" ] ; then
        echo_t "Starting ${CUJO_AGENT_LOG}..."
        echo_t "[ADVSEC_LOG_START]" >> $ADVSEC_AGENT_LOG_PATH
        ${RUNTIME_DIR}/bin/launch-${CUJO_AGENT} start 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        sysctl -w net.core.optmem_max=65536
    else
        echo_t '${CUJO_AGENT_LOG} is already running...'
    fi
}

advsec_agent_status_running()
{
    local pid WAITED tries
    ${RUNTIME_DIR}/bin/cujo-agent-status running &
    pid=$!
    WAITED=0
    while kill -0 "$pid" 2>/dev/null && [ ${WAITED} -lt 5 ]; do
        sleep 1
        WAITED=$((WAITED + 1))
    done
    if kill -0 "$pid" 2>/dev/null; then
        echo_t "cujo-agent-status hung for more than 5 seconds, killing pid=${pid}"
        tries=1
        while kill -0 "$pid" 2>/dev/null; do
            tries=$((tries + 1))
            if [ $tries -ge 4 ]; then
                kill -9 "$pid"
            else
                kill "$pid"
            fi
            sleep 1
        done
        wait "$pid" 2>/dev/null
        return 2
    fi
    wait "$pid"
    return $?
}

advsec_wait_for_agent()
{
    if [ "$1" != "" ]; then
        TIMEOUT=$1
    else
        TIMEOUT=60
    fi
    sleep $TIMEOUT
    advsec_agent_status_running
    EXIT_STATUS=$?
    RETRY_CNT=3
    while [ ${EXIT_STATUS} -ne 0 ] && [ ${RETRY_CNT} -gt 0 ]; do
        echo_t "${CUJO_AGENT_LOG} is not active...keep waiting...iteration=$RETRY_CNT"
        sleep 5s
        advsec_agent_status_running
        EXIT_STATUS=$?
        (( RETRY_CNT-- ))
    done
}

advsec_agent_start_fp()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "fingerprint" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
    touch ${ADVSEC_DF_ENABLED_PATH}
}

advsec_agent_start_sb()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "safebro.reputation" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
    touch ${SAFEBRO_ENABLE}
}

advsec_agent_start_sf()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "tcptracker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
    touch ${SOFTFLOWD_ENABLE}
    if [ ! -e ${ADVSEC_APPBLOCK_PATH} ]; then
        start_iot_blocker
    fi
}

advsec_stop_agent()
{
    ${RUNTIME_DIR}/bin/launch-${CUJO_AGENT} stop 2>&1 >> $ADVSEC_AGENT_LOG_PATH
}

advsec_agent_stop_fp()
{
    if [ -e ${ADVSEC_DF_ENABLED_PATH} ]; then
        ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "fingerprint" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        rm ${ADVSEC_DF_ENABLED_PATH}
    fi
}

advsec_agent_stop_sb()
{
    if [ -e ${SAFEBRO_ENABLE} ]; then
        ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "safebro.reputation" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        rm ${SAFEBRO_ENABLE}
    fi
}

advsec_agent_stop_sf()
{
    if [ -e ${SOFTFLOWD_ENABLE} ]; then
        ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "tcptracker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        rm ${SOFTFLOWD_ENABLE}
        if [ ! -e ${ADVSEC_APPBLOCK_PATH} ]; then
            stop_iot_blocker
        fi
    fi
}

start_adv_parental_control()
{
    if [ "$MODEL_NUM" = "TG1682G" ] || [ "$MODEL_NUM" = "DPC3941" ] || [ "$MODEL_NUM" = "TG3482G" ] || [ "$MODEL_NUM" = "TG4482A" ] || [ "$MODEL_NUM" = "SR203" ] || [ "$MODEL_NUM" = "VTER11QEL" ]; then
        sysctl -w net.netfilter.nf_conntrack_acct=1
    fi

    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "apptracker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
    touch ${ADV_PARENTAL_CONTROL_PATH}
}

stop_adv_parental_control()
{
    if [ "$MODEL_NUM" = "TG1682G" ] || [ "$MODEL_NUM" = "DPC3941" ] || [ "$MODEL_NUM" = "TG3482G" ] || [ "$MODEL_NUM" = "TG4482A" ] || [ "$MODEL_NUM" = "SR203" ] || [ "$MODEL_NUM" = "VTER11QEL" ]; then
        sysctl -w net.netfilter.nf_conntrack_acct=0
    fi
    if [ -e ${ADV_PARENTAL_CONTROL_PATH} ];then
        ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "apptracker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        rm ${ADV_PARENTAL_CONTROL_PATH}
    fi
}

start_privacy_protection()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "safebro.trackerblock" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
    touch ${PRIVACY_PROTECTION_PATH}
}

stop_privacy_protection()
{
    if [ -e ${PRIVACY_PROTECTION_PATH} ];then
        ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "safebro.trackerblock" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        rm ${PRIVACY_PROTECTION_PATH}
    fi
}

start_app_blocker()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "appblocker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
    touch ${ADVSEC_APPBLOCK_PATH}
    if [ ! -e ${SOFTFLOWD_ENABLE} ]; then
        start_iot_blocker
    fi
}

stop_app_blocker()
{
    if [ -e ${ADVSEC_APPBLOCK_PATH} ]; then
        ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "appblocker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
        rm ${ADVSEC_APPBLOCK_PATH}
        if [ ! -e ${SOFTFLOWD_ENABLE} ]; then
            stop_iot_blocker
        fi
    fi
}

start_iot_blocker()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature on "iotblocker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
}

stop_iot_blocker()
{
    ${RUNTIME_DIR}/bin/${CUJO_AGENT}-feature off "iotblocker" 2>&1 >> $ADVSEC_AGENT_LOG_PATH
}

advsec_agent_create_ipsets()
{
    raptr set -n | grep ipset | sh
    touch ${ADVSEC_IPSETLIST_CREATED}
}

advsec_agent_flush_ipsets()
{
    ipset flush
    ipset destroy cujo_iotblock_mac
    ipset destroy cujo_iotblock_ip4
    ipset destroy cujo_iotblock_ip6
    ipset destroy cujo_iotblock_ip4_mac
    ipset destroy cujo_iotblock_ip6_mac
    rm -f ${ADVSEC_IPSETLIST_CREATED}
}

advsec_agent_restart_needed()
{
	result="0"
	#Check for cloud socket connection
	if [ -e ${SOFTFLOWD_ENABLE} ] || [ -e ${ADV_PARENTAL_CONTROL_PATH} ]; then
		if [ -e ${ADVSEC_CLOUD_IP} ] && [ -e ${ADVSEC_ASSOC_SUCCESS} ]; then
			ip_port=$(cat "${ADVSEC_CLOUD_IP}")
			if [ "${ip_port}" != "" ]; then
				stat=$(sysevent get wan-status)
				if [ "${stat}" = "started" ]; then
					res=$(netstat -an | grep -F "${ip_port}" | grep "ESTABLISHED")
					if [ "${res}" = "" ]; then
						result="1"
						touch ${ADVSEC_AGENT_SHUTDOWN}
						echo_t "[ADVSEC] ${CUJO_AGENT_LOG} is going to restart due to no websocket connection..." >> ${ADVSEC_AGENT_LOG_PATH}
						echo_t "netstat output: $res" >> ${ADVSEC_AGENT_LOG_PATH}
						echo_t "IP_PORT: $ip_port" >> ${ADVSEC_AGENT_LOG_PATH}
					fi
				fi
			fi
		fi
	fi
	echo ${result}
}

advsec_is_alive() {

	if [ "$1" = "${CUJO_AGENT}" ]
	then
        PROCESS_PID=$(pidof ${CUJO_AGENT})
	fi
	echo $PROCESS_PID
}

advsec_stop_process() {
	echo_t "Stopping process " $1
	if [ "$1" = "${CUJO_AGENT}" ]
	then
		PROCESS_PID=$(pidof ${CUJO_AGENT})
	fi
	if [ "$PROCESS_PID" != "" ]; then
		kill -TERM $PROCESS_PID
	fi
	echo_t "[ADVSEC_LOG_STOP]" >> $ADVSEC_AGENT_LOG_PATH
}

advsec_cleanup_config() {
	rm -rf $INFO_DIR

        if [ -e ${ADVSEC_SAFEBRO_SETTING} ]; then
                rm -rf ${ADVSEC_SAFEBRO_SETTING}
        fi

}

advsec_cleanup_config_agent() {
    if [ -e ${ADVSEC_IPSETLIST_CREATED} ]; then
        rm -f ${ADVSEC_IPSETLIST_CREATED}
    fi

    if [ -e $DAEMONS_HIBERNATING ]; then
        rm -f $DAEMONS_HIBERNATING
    fi

    if [ -e ${ADVSEC_ASSOC_SUCCESS} ]; then
        rm -f ${ADVSEC_ASSOC_SUCCESS}
    fi

    if [ -e ${ADVSEC_SAFEBRO_SETTING} ]; then
        rm ${ADVSEC_SAFEBRO_SETTING}
    fi

    if [ -e ${ADV_PARENTAL_CONTROL_ACTIVEMACSFILE} ]; then
        rm ${ADV_PARENTAL_CONTROL_ACTIVEMACSFILE}
    fi

    if [ -e ${ADVSEC_CLOUD_HOST} ]; then
        rm ${ADVSEC_CLOUD_HOST}
    fi

    if [ -e ${ADVSEC_DEVICE_CERT} ]; then
        rm ${ADVSEC_DEVICE_CERT}
    fi

    advsec_cleanup_config
}

start_ni_service()
{
    if [ -f $ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH ] && [ -f $ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH ]; then
        if systemctl list-unit-files cujo-ni.service 2>/dev/null | grep -q '^cujo-ni\.service'; then
            echo_t "[ADVSEC] Starting cujo-ni service" >> ${ADVSEC_AGENT_LOG_PATH}
            systemctl start cujo-ni.service
            t2CountNotify "SYS_INFO_CUJO_NI_start"
        fi
    fi
}

stop_ni_service()
{
    if systemctl list-unit-files cujo-ni.service 2>/dev/null | grep -q '^cujo-ni\.service'; then
        echo_t "[ADVSEC] Stopping cujo-ni service" >> ${ADVSEC_AGENT_LOG_PATH}
        systemctl stop cujo-ni.service
        t2CountNotify "SYS_INFO_CUJO_NI_stop"
    fi
}

advsec_restart_agent() {
    if advsec_is_bridge_mode; then
        echo_t "[ADVSEC] Device is in Bridge Mode, not restarting ${CUJO_AGENT_LOG}" >> ${ADVSEC_AGENT_LOG_PATH}
        return 1
    fi
    if [ ! -f $ADVSEC_INITIALIZING ]; then
        local was_initialized=0 recovering_init=0
        [ -f $ADVSEC_INITIALIZED ] && was_initialized=1
        # Marker files do not exist if the initial -enable never completed, so
        # apply the configured features, but only if advsec was enabled.
        if [ ${was_initialized} -eq 0 ] && [ -e ${ADVSEC_ENABLE_REQUESTED} ]; then
            recovering_init=1
        fi
        touch $ADVSEC_INITIALIZING
        if [ "$1" != "" ]; then
            echo_t "[ADVSEC] Restarting ${CUJO_AGENT_LOG} due to $1..." >> ${ADVSEC_AGENT_LOG_PATH}
        else
            echo_t "[ADVSEC] Restarting ${CUJO_AGENT_LOG} due to Selfheal..." >> ${ADVSEC_AGENT_LOG_PATH}
        fi

        stop_ni_service

        advsec_stop_agent

        advsec_cleanup_config_agent

        sleep 5

        start_ni_service

        if [ ! -e ${ADVSEC_IPSETLIST_CREATED} ]
        then
            advsec_agent_create_ipsets
        fi

        advsec_start_agent
        advsec_wait_for_agent 30

        if [ ${EXIT_STATUS} -ne 0 ]; then
            if [ -n "$(advsec_is_alive ${CUJO_AGENT})" ]; then
                echo_t "${CUJO_AGENT_LOG} is not responding, force killing and exiting..." >> ${ADVSEC_AGENT_LOG_PATH}
                advsec_stop_agent
            else
                echo_t "${CUJO_AGENT_LOG} is not active...exiting..." >> ${ADVSEC_AGENT_LOG_PATH}
            fi
            stop_ni_service
            advsec_cleanup_config_agent
            if [ -f $ADVSEC_INITIALIZED ]; then
                rm $ADVSEC_INITIALIZED
            fi
            rm $ADVSEC_INITIALIZING
            return 1
        fi

        if [ -e ${ADVSEC_DF_ENABLED_PATH} ] || { [ ${recovering_init} -eq 1 ] && [ "$DF_ENABLED" = "1" ]; }
        then
                advsec_agent_start_fp
                [ ${recovering_init} -eq 1 ] && echo_t "Device_Finger_Printing_enabled:true"
        fi

        if [ -e ${SAFEBRO_ENABLE} ] || { [ ${recovering_init} -eq 1 ] && [ "$ADVSEC_SB_ENABLED" = "1" ]; }
        then
                advsec_agent_start_sb
                [ ${recovering_init} -eq 1 ] && echo_t "ADV_SECURITY_SAFE_BROWSING_ENABLE"
        fi
        if [ -e ${SOFTFLOWD_ENABLE} ] || { [ ${recovering_init} -eq 1 ] && [ "$ADVSEC_SF_ENABLED" = "1" ]; }
        then
                advsec_agent_start_sf
                [ ${recovering_init} -eq 1 ] && echo_t "ADV_SECURITY_SOFTFLOWD_ENABLE"
        fi

        if { [ -e ${ADV_PARENTAL_CONTROL_PATH} ] || { [ ${recovering_init} -eq 1 ] && [ "$ADV_PC_ENABLED" = "1" ]; }; } && [ "$ADV_PC_RFC_ENABLED" = "1" ]
        then
               start_adv_parental_control
               [ ${recovering_init} -eq 1 ] && echo_t ${ADV_PARENTAL_CONTROL_ACTIVATED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
        fi

        if { [ -e ${PRIVACY_PROTECTION_PATH} ] || { [ ${recovering_init} -eq 1 ] && [ "$PRIVACY_PROTECTION_ENABLED" = "1" ]; }; } && [ "$PRIVACY_PROTECTION_RFC_ENABLED" = "1" ]
        then
               start_privacy_protection
               [ ${recovering_init} -eq 1 ] && echo_t ${PRIVACY_PROTECTION_ACTIVATED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
        fi

        if [ ${recovering_init} -eq 1 ]; then
            advsec_apply_post_ready_settings
        fi

        touch "$ADVSEC_INITIALIZED"

        rm $ADVSEC_INITIALIZING
    fi
}

advsec_get_agent_group_name() 
{
        agent_pid=$(pidof cujo-agent)
        if [ -n "$agent_pid" ]
        then
         agent_uid=$(awk '/[Uu][Ii][Dd]/{print $NF; exit}' /proc/"$agent_pid"/status)
         agentuser=$(awk -F: -v uid="$agent_uid" '$3 == uid {print $1; exit}' /etc/passwd)
         echo $agentuser
        fi

}

advsec_agent_loglevel()
{
      get_agentloglevel=$(${RUNTIME_DIR}/bin/cujo-agent-log | awk '{print $NF}')
      if [ "$get_agentloglevel" != "$1" ]; then
         set_agentloglevel="${RUNTIME_DIR}/bin/cujo-agent-log $1"
         ${set_agentloglevel}
         echo_t "${CUJO_AGENT} LogLevel changed from LogLevel-$get_agentloglevel to LogLevel-$1" >> ${ADVSEC_AGENT_LOG_PATH}
      fi
}

advsec_agent_get_safebro_config()
{
    safebro_json=$(${RUNTIME_DIR}/bin/${CUJO_AGENT_STATUS} safebro-config)
    echo $safebro_json > ${ADVSEC_SAFEBRO_SETTING}
}

wait_for_lanip()
{
    ip_retry_limit=6
    while [ ${ip_retry_limit} -gt 0 ]; do
        lanipv6addr=$(ip -6 a s brlan0 | grep global | cut -d " " -f 6)
        lanipv4addr=$(ip -4 a s brlan0 | grep global | cut -d " " -f 6)
        if [ "$lanipv6addr" = "" ] || [ "$lanipv4addr" = "" ]; then
             echo_t "Waiting for LAN ipv6 and ipv4 address..." >> ${ADVSEC_AGENT_LOG_PATH}
             sleep 10
             (( ip_retry_limit-- ))
        else
             echo_t "LAN IPv6 Address: $lanipv6addr and IPv4 Address: $lanipv4addr" >> ${ADVSEC_AGENT_LOG_PATH}
             break
        fi
    done
}

enable_icmpv6()
{
    touch $ADVSEC_DF_ICMPv6_ENABLED_PATH
    echo_t ${DF_ICMPv6_RFC_ENABLED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "FR" ]; then
        do_firewall_restart
    fi
}

disable_icmpv6()
{
    rm -f $ADVSEC_DF_ICMPv6_ENABLED_PATH
    echo_t ${DF_ICMPv6_RFC_DISABLED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "FR" ]; then
        do_firewall_restart
    fi
}

enable_wsdiscovery()
{
    touch $ADVSEC_WS_DISCOVERY_ENABLED_PATH
    echo_t ${ADV_WS_DISCOVERY_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "FR" ]; then
        do_firewall_restart
    fi
}

disable_wsdiscovery()
{
    rm -f $ADVSEC_WS_DISCOVERY_ENABLED_PATH
    echo_t ${ADV_WS_DISCOVERY_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "FR" ]; then
        do_firewall_restart
    fi
}

enable_otm()
{
    echo_t ${ADV_OTM_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    if [ "$1" = "RR" ]; then
        advsec_restart_agent "OTM_RFC_Enabled"
    fi
}

disable_otm()
{
    echo_t ${ADV_OTM_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    if [ "$1" = "RR" ]; then
        advsec_restart_agent "OTM_RFC_Disabled"
    fi
}

enable_agent()
{
    touch $ADVSEC_AGENT_ENABLED_PATH
    echo_t ${ADV_AGENT_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AdvSecAgent_RFC_Enabled"
    fi
}

disable_agent()
{
    rm -f $ADVSEC_AGENT_ENABLED_PATH
    echo_t ${ADV_AGENT_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AdvSecAgent_RFC_Disabled"
    fi
}

enable_safebro_iprules()
{
    touch $ADVSEC_SAFEBROWSING_ENABLED_PATH
    echo_t ${ADV_SAFEBROWSING_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentSafeBrowsing_RFC_Enabled"
    fi
    if [ "$2" = "FR" ]; then
        do_firewall_restart
    fi
}

disable_safebro_iprules()
{
    rm -f $ADVSEC_SAFEBROWSING_ENABLED_PATH
    echo_t ${ADV_SAFEBROWSING_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentSafeBrowsing_RFC_Disabled"
    fi
    if [ "$2" = "FR" ]; then
        do_firewall_restart
    fi
}

enable_cujotelemetrywififp()
{
    touch $ADVSEC_CUJOTELEMETRYWIFIFP_ENABLED_PATH
    echo_t ${ADV_CUJOTELEMETRYWIFIFP_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentCujoTelemetryWiFiFP_RFC_Enabled"
    fi
}

disable_cujotelemetrywififp()
{
    rm -f $ADVSEC_CUJOTELEMETRYWIFIFP_ENABLED_PATH
    echo_t ${ADV_CUJOTELEMETRYWIFIFP_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentCujoTelemetryWiFiFP_RFC_Disabled"
    fi
}

enable_cujotracer()
{
    touch $ADVSEC_CUJOTRACER_ENABLED_PATH
    echo_t ${ADV_CUJOTRACER_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentCujoTracer_RFC_Enabled"
    fi
}

disable_cujotracer()
{
    rm -f $ADVSEC_CUJOTRACER_ENABLED_PATH
    echo_t ${ADV_CUJOTRACER_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentCujoTracer_RFC_Disabled"
    fi
}

enable_cujotelemetry()
{
    touch $ADVSEC_CUJOTELEMETRY_ENABLED_PATH
    echo_t ${ADV_CUJOTELEMETRY_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentCujoTelemetry_RFC_Enabled"
    fi
}

disable_cujotelemetry()
{
    rm -f $ADVSEC_CUJOTELEMETRY_ENABLED_PATH
    echo_t ${ADV_CUJOTELEMETRY_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentCujoTelemetry_RFC_Disabled"
    fi
}

enable_networkintelligence()
{
    touch $ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH
    echo_t ${ADV_NETWORKINTELLIGENCE_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentNetworkIntelligence_RFC_Enabled"
    fi

    if [ "$2" = "FR" ]; then
        do_firewall_restart
    fi
}

disable_networkintelligence()
{
    rm -f $ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH
    echo_t ${ADV_NETWORKINTELLIGENCE_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentNetworkIntelligence_RFC_Disabled"
    fi

    if [ "$2" = "FR" ]; then
        do_firewall_restart
    fi
}

activate_networkintelligence()
{
    touch $ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH
    if [ -f "$ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH" ]; then
        echo_t ${ADV_NETWORKINTELLIGENCE_ACTIVATE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentNetworkIntelligence_Activated"
    fi

    if [ "$2" = "FR" ]; then
        do_firewall_restart
    fi
}

deactivate_networkintelligence()
{
    rm -f $ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH
    if [ -f "$ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH" ]; then
        echo_t ${ADV_NETWORKINTELLIGENCE_DEACTIVATE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentNetworkIntelligence_Deactivated"
    fi

    if [ "$2" = "FR" ]; then
        do_firewall_restart
    fi
}

enable_sate()
{
    touch $ADVSEC_SATE_ENABLED_PATH
    echo_t ${ADV_SATE_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentSentryAtTheEdge_RFC_Enabled"
    fi
}

disable_sate()
{
    rm -f $ADVSEC_SATE_ENABLED_PATH
    echo_t ${ADV_SATE_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentSentryAtTheEdge_RFC_Disabled"
    fi
}

enable_tcptracker_filter_devices()
{
    touch $ADVSEC_TCPTRACKER_FILTER_DEVICES_ENABLED_PATH
    echo_t ${ADV_TCPTRACKER_FILTER_DEVICES_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentTCPTrackerFilterDevices_RFC_Enabled"
    fi
}

disable_tcptracker_filter_devices()
{
    rm -f $ADVSEC_TCPTRACKER_FILTER_DEVICES_ENABLED_PATH
    echo_t ${ADV_TCPTRACKER_FILTER_DEVICES_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentTCPTrackerFilterDevices_RFC_Disabled"
    fi
}

enable_doh_blocking()
{
    touch $ADVSEC_DOH_BLOCKING_ENABLED_PATH
    echo_t ${ADV_DOH_BLOCKING_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentDoHBlocking_RFC_Enabled"
    fi
}

disable_doh_blocking()
{
    rm -f $ADVSEC_DOH_BLOCKING_ENABLED_PATH
    echo_t ${ADV_DOH_BLOCKING_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentDoHBlocking_RFC_Disabled"
    fi
}

enable_dns_ech_blocking()
{
    touch $ADVSEC_DNS_ECH_BLOCKING_ENABLED_PATH
    echo_t ${ADV_DNS_ECH_BLOCKING_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentDNSECHBlocking_RFC_Enabled"
    fi
}

disable_dns_ech_blocking()
{
    rm -f $ADVSEC_DNS_ECH_BLOCKING_ENABLED_PATH
    echo_t ${ADV_DNS_ECH_BLOCKING_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentDNSECHBlocking_RFC_Disabled"
    fi
}

enable_dfmlo()
{
    touch $ADVSEC_DFMLO_ENABLED_PATH
    echo_t ${ADV_DFMLO_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentDFMLO_RFC_Enabled"
    fi
}

disable_dfmlo()
{
    rm -f $ADVSEC_DFMLO_ENABLED_PATH
    echo_t ${ADV_DFMLO_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentDFMLO_RFC_Disabled"
    fi
}

enable_wifidatacollection()
{
    if [ -f $ADVSEC_WIFIDCL_INIT_PATH ]; then
        touch $ADVSEC_WIFIDATACOLLECTION_ENABLED_PATH
        echo_t ${ADV_WIFIDATACOLLECTION_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

        if [ "$1" = "RR" ]; then
            advsec_restart_agent "AgentWifiDataCollection_RFC_Enabled"
        fi
    fi
}

disable_wifidatacollection()
{
    rm -rf $ADVSEC_WIFIDATACOLLECTION_ENABLED_PATH
    echo_t ${ADV_WIFIDATACOLLECTION_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "AgentWifiDataCollection_RFC_Disabled"
    fi
}

enable_levl()
{
    if [ -f $ADVSEC_WIFIDCL_INIT_PATH ]; then
        touch $ADVSEC_LEVL_ENABLED_PATH
        echo_t ${ADV_LEVL_RFC_ENABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

        if [ "$1" = "RR" ]; then
            advsec_restart_agent "Levl_RFC_Enabled"
        fi
        if [ "$2" = "FR" ]; then
            do_firewall_restart
        fi
    fi
}

disable_levl()
{
    rm -rf $ADVSEC_LEVL_ENABLED_PATH
    echo_t ${ADV_LEVL_RFC_DISABLE_LOG} >> ${ADVSEC_AGENT_LOG_PATH}

    if [ "$1" = "RR" ]; then
        advsec_restart_agent "Levl_RFC_Disabled"
    fi
}

do_firewall_restart()
{
    raptr -n -4 set | grep -v ipset > $CUJO_AGENT_RULES_V4_PATH
    raptr -n -6 set | grep -v ipset > $CUJO_AGENT_RULES_V6_PATH
    echo_t "${CUJO_AGENT_LOG} triggering firewall restart..." >> ${ADVSEC_AGENT_LOG_PATH}
    sysevent set firewall-restart

    if [ "$1" = "wait" ]; then
        fw_retries=10
        while [ ${fw_retries} -gt 0 ]; do
            fw_stat=$(sysevent get firewall-status)
            if [ "${fw_stat}" = "starting" ]; then
                echo_t "starting firewall" >> ${ADVSEC_AGENT_LOG_PATH}
                break
            else
                usleep 100000
                ((fw_retries--))
            fi
        done

        fw_retries=20
        while [ ${fw_retries} -gt 0 ]; do
            fw_stat=$(sysevent get firewall-status)
            if [ "${fw_stat}" = "started" ]; then
                break
            else
                usleep 100000
                ((fw_retries--))
            fi
        done
        if [ "${fw_stat}" = "started" ]; then
            echo_t "firewall restart success" >> ${ADVSEC_AGENT_LOG_PATH}
        else
            echo_t "firewall-status: ${fw_stat} firewall restart failed" >> ${ADVSEC_AGENT_LOG_PATH}
        fi
    fi
}

advsec_apply_post_ready_settings()
{
    if [ "$DF_ICMPv6_RFC_ENABLED" = "1" ]; then
        enable_icmpv6
    else
        disable_icmpv6
    fi

    if [ "$ADVSEC_WS_DISCOVERY_RFC_ENABLED" = "1" ]; then
            enable_wsdiscovery
    else
            disable_wsdiscovery
    fi

    if [ "$ADVSEC_OTM_RFC_ENABLED" = "1" ]; then
            enable_otm
    else
            disable_otm
    fi

    if [ "$ADVSEC_CUJOTRACER_RFC_ENABLED" = "1" ]; then
            enable_cujotracer
    else
            disable_cujotracer
    fi

    if [ "$ADVSEC_CUJOTELEMETRY_RFC_ENABLED" = "1" ]; then
            enable_cujotelemetry
    else
            disable_cujotelemetry
    fi

    if [ "$ADVSEC_WIFIDATACOLLECTION_RFC_ENABLED" = "1" ]; then
            enable_wifidatacollection
    else
            disable_wifidatacollection
    fi

    if [ "$ADVSEC_LEVL_RFC_ENABLED" = "1" ]; then
            enable_levl
    else
            disable_levl
    fi

    if [ "$ADVSEC_AGENT_RFC_ENABLED" = "1" ]; then
            enable_agent
    else
            disable_agent
    fi

    if [ "$ADVSEC_SAFEBROWSING_RFC_ENABLED" = "1" ]; then
            enable_safebro_iprules
    else
            disable_safebro_iprules
    fi

    if [ "$ADVSEC_CUJOTELEMETRYWIFIFP_RFC_ENABLED" = "1" ]; then
            enable_cujotelemetrywififp
    else
            disable_cujotelemetrywififp
    fi

    do_firewall_restart "wait"

    # raptr [-q] option is broken in v2021-Q3-C release and it's been fixed in v2021-Q4-C release.
    # In worstcase scenario, if [-q] option fails in future CUJO integration,
    # To avoid flooding of logs in ConsoleLog.txt, we have re-directed stderr output
    # from 'raptr check' to /rdklogs/logs/agent.txt
    if raptr -q check 2>> ${ADVSEC_AGENT_LOG_PATH}; then
        echo_t "Rules are loaded correctly" >> ${ADVSEC_AGENT_LOG_PATH}
    else
        do_firewall_restart "wait"
    fi

    AGENT_USER=$(advsec_get_agent_group_name)
    if [ "${AGENT_USER}" = "root" ]; then
        echo_t ${AGENT_RUNNING_AS_ROOT_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    elif [ "${AGENT_USER}" = "${CUJO_AGENT_USER_NAME}" ]; then
        echo_t ${AGENT_RUNNING_AS_NON_ROOT_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi
}
