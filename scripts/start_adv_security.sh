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
source $(dirname $(realpath ${0}))/advsec.sh

source /etc/utopia/service.d/log_capture_path.sh

export RUNTIME_BIN_DIR="$(dirname $(realpath ${0}))"

start_device_services()
{

if [ "$1" = "-enable" ]
then

    bridge_mode=$(syscfg get bridge_mode)
    if [ "$bridge_mode" = "2" ]; then
        echo_t "Advanced Security : Device is in Bridge Mode, do not launch agent!" >> ${ADVSEC_AGENT_LOG_PATH}
        exit 0
    fi

    if [ "x$(advsec_is_agent_installed)" == "xYES" ]; then
        echo_t "Advanced Security : ${CUJO_AGENT_LOG} is installed on the device" >> ${ADVSEC_AGENT_LOG_PATH}
    else
        echo_t "Advanced Security : ${CUJO_AGENT_LOG} is not installed on the device..." >> ${ADVSEC_AGENT_LOG_PATH}
        exit 0
    fi

    if [ -f $ADVSEC_INITIALIZING ]; then
        echo_t "Advanced Security Service is already being initialized" >> ${ADVSEC_AGENT_LOG_PATH}
        exit 0
    fi

    touch $ADVSEC_INITIALIZING
    touch $ADVSEC_ENABLE_REQUESTED

    if [ -f $DAEMONS_HIBERNATING ]; then
        rm $DAEMONS_HIBERNATING
    fi

    wait_for_lanip

    if [ "$ADVSEC_NETWORKINTELLIGENCE_RFC_ENABLED" = "1" ]; then
        enable_networkintelligence
    else
        disable_networkintelligence
    fi

    if [ "$ADVSEC_NETWORKINTELLIGENCE_ACTIVATED" = "1" ]; then
        activate_networkintelligence
    else
        deactivate_networkintelligence
    fi

    start_ni_service

    start_agent_services

    touch $ADVSEC_INITIALIZED

    if [ "$DF_ENABLED" = "1" ]; then
        echo_t "Device_Finger_Printing_enabled:true"
    fi

    if [ "$ADVSEC_SB_ENABLED" = "1" ]
    then
        start_advsec_safe_browsing
    else
        echo_t "ADV_SECURITY_SAFE_BROWSING_DISABLE"
    fi
    if [ "$ADVSEC_SF_ENABLED" = "1" ]
    then
        start_advsec_softflowd
    else
        echo_t "ADV_SECURITY_SOFTFLOWD_DISABLE"
    fi

    if [ "$ADV_PC_ENABLED" = "1" ] && [ "$ADV_PC_RFC_ENABLED" = "1" ]; then
        advanced_parental_control_setup "-startAdvPC"
    fi

    if [ "$PRIVACY_PROTECTION_ENABLED" = "1" ] && [ "$PRIVACY_PROTECTION_RFC_ENABLED" = "1" ]; then
        privacy_protection_setup "-startPrivProt"
    fi

    advsec_apply_post_ready_settings

    if [ -f $ADVSEC_INITIALIZING ]; then
        rm $ADVSEC_INITIALIZING
    fi

    exit 0
elif [ "$1" = "-disable" ]
then

    stop_ni_service

    stop_agent_services

    if [ "$DF_ENABLED" != "1" ]; then
        echo_t "Device_Finger_Printing_enabled:false"
    fi

    if [ -f $ADVSEC_INITIALIZED ]; then
        rm $ADVSEC_INITIALIZED
    fi

    if [ -f $ADVSEC_INITIALIZING ]; then
        rm $ADVSEC_INITIALIZING
    fi

    rm -f $ADVSEC_ENABLE_REQUESTED

    if [ -f $SOFTFLOWD_ENABLE ]; then
        rm $SOFTFLOWD_ENABLE
    fi

    if [ -f $SAFEBRO_ENABLE ]; then
        rm $SAFEBRO_ENABLE
    fi

    if [ -f $ADVSEC_AGENT_SHUTDOWN ]; then
        rm $ADVSEC_AGENT_SHUTDOWN
    fi

    if [ -f $ADVSEC_DF_ICMPv6_ENABLED_PATH ]; then
        rm $ADVSEC_DF_ICMPv6_ENABLED_PATH
    fi

    if [ -f $ADVSEC_WS_DISCOVERY_ENABLED_PATH ]; then
        rm $ADVSEC_WS_DISCOVERY_ENABLED_PATH
    fi

    if [ -f $ADVSEC_USERSPACE_ENABLED_PATH ]; then
        rm $ADVSEC_USERSPACE_ENABLED_PATH
    fi

    if [ -f $ADVSEC_AGENT_ENABLED_PATH ]; then
        rm $ADVSEC_AGENT_ENABLED_PATH
    fi

    if [ -f $ADVSEC_SAFEBROWSING_ENABLED_PATH ]; then
        rm $ADVSEC_SAFEBROWSING_ENABLED_PATH
    fi

    if [ -f $ADVSEC_CUJOTELEMETRYWIFIFP_ENABLED_PATH ]; then
        rm $ADVSEC_CUJOTELEMETRYWIFIFP_ENABLED_PATH
    fi

    if [ -f $ADVSEC_CUJOTRACER_ENABLED_PATH ]; then
        rm $ADVSEC_CUJOTRACER_ENABLED_PATH
    fi

    if [ -f $ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH ]; then
        rm $ADVSEC_NETWORKINTELLIGENCE_ENABLED_PATH
    fi

    if [ -f $ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH ]; then
        rm $ADVSEC_NETWORKINTELLIGENCE_ACTIVATED_PATH
    fi

    if [ -f $ADVSEC_CUJOTELEMETRY_ENABLED_PATH ]; then
        rm $ADVSEC_CUJOTELEMETRY_ENABLED_PATH
    fi

    if [ -f $ADVSEC_SATE_ENABLED_PATH ]; then
        rm $ADVSEC_SATE_ENABLED_PATH
    fi

    if [ -f $ADVSEC_TCPTRACKER_FILTER_DEVICES_ENABLED_PATH ]; then
        rm $ADVSEC_TCPTRACKER_FILTER_DEVICES_ENABLED_PATH
    fi

    if [ -f $ADVSEC_DOH_BLOCKING_ENABLED_PATH ]; then
        rm $ADVSEC_DOH_BLOCKING_ENABLED_PATH
    fi

    if [ -f $ADVSEC_DNS_ECH_BLOCKING_ENABLED_PATH ]; then
        rm $ADVSEC_DNS_ECH_BLOCKING_ENABLED_PATH
    fi

    if [ -f $ADVSEC_DFMLO_ENABLED_PATH ]; then
        rm $ADVSEC_DFMLO_ENABLED_PATH
    fi

    if [ -f $ADVSEC_WIFIDATACOLLECTION_ENABLED_PATH ]; then
        rm $ADVSEC_WIFIDATACOLLECTION_ENABLED_PATH
    fi

    exit 0
fi
}

start_agent_services()
{
    advsec_agent_create_ipsets
    advsec_start_agent
    advsec_wait_for_agent

    if [ ${EXIT_STATUS} -ne 0 ]; then
        if [ -n "$(advsec_is_alive ${CUJO_AGENT})" ]; then
            echo_t "${CUJO_AGENT_LOG} is not responding, force killing and exiting..." >> ${ADVSEC_AGENT_LOG_PATH}
            advsec_stop_agent
        else
            echo_t "${CUJO_AGENT_LOG} is not active...exiting..." >> ${ADVSEC_AGENT_LOG_PATH}
        fi
        if [ -f $ADVSEC_INITIALIZED ]; then
            rm $ADVSEC_INITIALIZED
        fi
        stop_ni_service
        rm $ADVSEC_INITIALIZING
        exit 0
    fi

    if [ "$DF_ENABLED" = "1" ]; then
        advsec_agent_start_fp
    fi
}

stop_agent_services()
{
    stop_privacy_protection
    stop_adv_parental_control
    advsec_agent_stop_sf
    advsec_agent_stop_sb
    advsec_agent_stop_fp
    advsec_stop_agent
    retries=5;
    echo "Clearing Cujo iptables rules..." >> ${ADVSEC_AGENT_LOG_PATH}
    raptr clear
    while [ ${retries} -gt 0 ]; do
        if raptr -q check -N; then
            echo_t "Cujo iptables rules successfully cleared..." >> ${ADVSEC_AGENT_LOG_PATH}
            break
        fi
        sleep 1
        ((retries--))
        raptr clear
    done
    advsec_agent_flush_ipsets
    advsec_cleanup_config_agent
}

start_advsec_safe_browsing()
{
    advsec_agent_start_sb
    echo_t "ADV_SECURITY_SAFE_BROWSING_ENABLE"
}

stop_advsec_safe_browsing()
{
    advsec_agent_stop_sb
    echo_t "ADV_SECURITY_SAFE_BROWSING_DISABLE"
    if [ -e ${ADVSEC_LOOKUP_EXCEED_COUNT_FILE} ]; then
        rm ${ADVSEC_LOOKUP_EXCEED_COUNT_FILE}
    fi
}

start_advsec_softflowd()
{
    advsec_agent_start_sf
    echo_t "ADV_SECURITY_SOFTFLOWD_ENABLE"
}

stop_advsec_softflowd()
{
    advsec_agent_stop_sf
    echo_t "ADV_SECURITY_SOFTFLOWD_DISABLE"
}

start_advanced_security()
{
    if [ "$1" = "-start" ]
    then
            if [ "$2" = "sb" ]
            then
                start_advsec_safe_browsing
            fi
            if [ "$3" = "sf" ]
            then
                start_advsec_softflowd
            fi
    fi

    if [ "$1" = "-stop" ]
    then
            if [ "$2" = "sb" ]
            then
                stop_advsec_safe_browsing
            fi
            if [ "$3" = "sf" ]
            then
                stop_advsec_softflowd
            fi
    fi
}

advanced_parental_control_setup()
{
    if [ "$1" = "-startAdvPC" ]
    then
        start_adv_parental_control
        echo_t ${ADV_PARENTAL_CONTROL_ACTIVATED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi

    if [ "$1" = "-stopAdvPC" ]
    then
        stop_adv_parental_control
        echo_t ${ADV_PARENTAL_CONTROL_DEACTIVATED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi
}

privacy_protection_setup()
{
    if [ "$1" = "-startPrivProt" ]
    then
        start_privacy_protection
        echo_t ${PRIVACY_PROTECTION_ACTIVATED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi

    if [ "$1" = "-stopPrivProt" ]
    then
        stop_privacy_protection
        echo_t ${PRIVACY_PROTECTION_DEACTIVATED_LOG} >> ${ADVSEC_AGENT_LOG_PATH}
    fi
}

if [ "$1" = "-enable" ] || [ "$1" = "-disable" ]
then
    start_device_services $1 $2 $3
fi

if [ "$1" = "-start" ] || [ "$1" = "-stop" ]
then
    start_advanced_security $1 $2 $3
fi

if [ "$1" = "-startAdvPC" ] || [ "$1" = "-stopAdvPC" ]
then
    if [ "$1" = "-startAdvPC" ] && [ "$ADV_PC_RFC_ENABLED" = "0" ]; then
        echo_t "${CUJO_AGENT_LOG} cannot activate AdvParentalControl feature due to RFC is disabled" >> ${ADVSEC_AGENT_LOG_PATH}
    else
        advanced_parental_control_setup $1
    fi
fi

if [ "$1" = "-startPrivProt" ] || [ "$1" = "-stopPrivProt" ]
then
    if [ "$1" = "-startPrivProt" ] && [ "$PRIVACY_PROTECTION_RFC_ENABLED" = "0" ]; then
        echo_t "${CUJO_AGENT_LOG} cannot activate PrivacyProtection feature due to RFC is disabled" >> ${ADVSEC_AGENT_LOG_PATH}
    else
        privacy_protection_setup $1
    fi
fi

if [ "$1" = "-configure_features" ]
then
    if [ "${ADVSEC_SB_ENABLED}" = "1" ]; then
        if [ ! -e ${SAFEBRO_ENABLE} ]; then
            start_advsec_safe_browsing
        fi
    else
        if [ -e ${SAFEBRO_ENABLE} ]; then
            stop_advsec_safe_browsing
        fi
    fi

    if [ "${ADVSEC_SF_ENABLED}" = "1" ]; then
        if [ ! -e ${SOFTFLOWD_ENABLE} ]; then
            start_advsec_softflowd
        fi
    else
        if [ -e ${SOFTFLOWD_ENABLE} ]; then
            stop_advsec_softflowd
        fi
    fi

    if [ "${ADV_PC_ENABLED}" = "1" ]; then
        if [ ! -e ${ADV_PARENTAL_CONTROL_PATH} ]; then
            if [ "$ADV_PC_RFC_ENABLED" = "0" ]; then
                echo_t "${CUJO_AGENT_LOG} cannot activate AdvParentalControl feature due to RFC is disabled" >> ${ADVSEC_AGENT_LOG_PATH}
            else
                advanced_parental_control_setup "-startAdvPC"
            fi
        fi
    else
        if [ -e ${ADV_PARENTAL_CONTROL_PATH} ]; then
            advanced_parental_control_setup "-stopAdvPC"
        fi
    fi

    if [ "${PRIVACY_PROTECTION_ENABLED}" = "1" ]; then
        if [ ! -e ${PRIVACY_PROTECTION_PATH} ]; then
            if [ "$PRIVACY_PROTECTION_RFC_ENABLED" = "0" ]; then
                 echo_t "${CUJO_AGENT_LOG} cannot activate PrivacyProtection feature due to RFC is disabled" >> ${ADVSEC_AGENT_LOG_PATH}
            else
                privacy_protection_setup "-startPrivProt"
            fi
        fi
    else
        if [ -e ${PRIVACY_PROTECTION_PATH} ]; then
            privacy_protection_setup "-stopPrivProt"
        fi
    fi

fi

if [ "$1" = "-enableICMP6" ]; then
   enable_icmpv6 "FR"
fi

if [ "$1" = "-disableICMP6" ]; then
   disable_icmpv6 "FR"
fi

if [ "$1" = "-enableOTM" ]; then
    enable_otm "RR"
fi

if [ "$1" = "-disableOTM" ]; then
    disable_otm "RR"
fi

if [ "$1" = "-enableNI" ]; then
    enable_networkintelligence
fi

if [ "$1" = "-disableNI" ]; then
    disable_networkintelligence
fi

if [ "$1" = "-enableNI_R" ]; then
    enable_networkintelligence "RR"
fi

if [ "$1" = "-disableNI_R" ]; then
    disable_networkintelligence "RR"
fi

if [ "$1" = "-activateNI" ]; then
    activate_networkintelligence
fi

if [ "$1" = "-deactivateNI" ]; then
    deactivate_networkintelligence
fi

if [ "$1" = "-activateNI_R" ]; then
    activate_networkintelligence "RR"
fi

if [ "$1" = "-deactivateNI_R" ]; then
    deactivate_networkintelligence "RR"
fi

if [ "$1" = "-enableWifiDCL" ]; then
    enable_wifidatacollection "RR"
fi

if [ "$1" = "-disableWifiDCL" ]; then
    disable_wifidatacollection "RR"
fi

if [ "$1" = "-enableLEVL" ]; then
    enable_wifidatacollection
    enable_levl
fi

if [ "$1" = "-enableLEVL_R" ]; then
    enable_wifidatacollection
    enable_levl "RR"
fi

if [ "$1" = "-disableLEVL" ]; then
    disable_levl
fi

if [ "$1" = "-disableLEVL_R" ]; then
    disable_levl "RR"
fi

if [ "$1" = "-enableAGT" ]; then
    enable_agent "RR"
fi

if [ "$1" = "-disableAGT" ]; then
    disable_agent "RR"
fi

if [ "$1" = "-enableSBRule" ]; then
    enable_safebro_iprules "RR" "FR"
fi

if [ "$1" = "-disableSBRule" ]; then
    disable_safebro_iprules "RR" "FR"
fi

if [ "$1" = "-enableCTW" ]; then
    enable_cujotelemetrywififp "RR"
fi

if [ "$1" = "-disableCTW" ]; then
    disable_cujotelemetrywififp "RR"
fi

if [ "$1" = "-enableCT" ]; then
    enable_cujotracer "RR"
fi

if [ "$1" = "-disableCT" ]; then
    disable_cujotracer "RR"
fi

if [ "$1" = "-enableCTD" ]; then
    enable_cujotelemetry "RR"
fi

if [ "$1" = "-disableCTD" ]; then
    disable_cujotelemetry "RR"
fi

if [ "$1" = "-enableSATE" ]; then
    enable_sate "RR"
fi

if [ "$1" = "-disableSATE" ]; then
    disable_sate "RR"
fi

if [ "$1" = "-enableTCPTrackerFilterDevices" ]; then
    enable_tcptracker_filter_devices "RR"
fi

if [ "$1" = "-disableTCPTrackerFilterDevices" ]; then
    disable_tcptracker_filter_devices "RR"
fi

if [ "$1" = "-enableDoHBlocking" ]; then
    enable_doh_blocking "RR"
fi

if [ "$1" = "-disableDoHBlocking" ]; then
    disable_doh_blocking "RR"
fi

if [ "$1" = "-enableDNSECHBlocking" ]; then
    enable_dns_ech_blocking "RR"
fi

if [ "$1" = "-disableDNSECHBlocking" ]; then
    disable_dns_ech_blocking "RR"
fi

if [ "$1" = "-enableDFMLO" ]; then
    enable_dfmlo
fi

if [ "$1" = "-enableDFMLO_R" ]; then
    enable_dfmlo "RR"
fi

if [ "$1" = "-disableDFMLO" ]; then
    disable_dfmlo
fi

if [ "$1" = "-disableDFMLO_R" ]; then
    disable_dfmlo "RR"
fi

if [ "$1" = "-enableWSDiscovery" ]; then
   enable_wsdiscovery "FR"
fi

if [ "$1" = "-disableWSDiscovery" ]; then
   disable_wsdiscovery "FR"
fi

if [ "$1" = "-restartAgent" ] && [ -e ${ADVSEC_DF_ENABLED_PATH} ]
then
    advsec_restart_agent $2
    do_firewall_restart "wait"
fi

if [ "$1" = "-agentloglevel" ]; then
   advsec_agent_loglevel $2
fi

if [ "$1" = "-getSafebroConfig" ]; then
   advsec_agent_get_safebro_config
fi
