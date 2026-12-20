#!/bin/sh
# Agente Wazuh do lab honey-ia (HONEY-IA-01).
# Le o log JSON do site isca e vigia os arquivos isca com FIM (varredura a cada 2 min).
set -eu

: "${WAZUH_MANAGER:?WAZUH_MANAGER required}"
: "${WAZUH_AGENT_NAME:?WAZUH_AGENT_NAME required}"

CONF=/var/ossec/etc/ossec.conf

sed -i \
  "0,/<address>.*<\/address>/s#<address>.*</address>#<address>${WAZUH_MANAGER}</address>#" \
  "$CONF"

# Bloco do lab sempre reescrito do zero (a versao 1 ia ate o fim do arquivo).
sed -i '/<!-- HONEY_IA_V1 -->/,$d' "$CONF"
sed -i '/<!-- HONEY_IA_BEGIN -->/,/<!-- HONEY_IA_END -->/d' "$CONF"

cat >> "$CONF" <<'WAZUHCONF'
<!-- HONEY_IA_BEGIN -->
<ossec_config>
  <sca>
    <enabled>no</enabled>
  </sca>
  <rootcheck>
    <disabled>yes</disabled>
  </rootcheck>
  <localfile>
    <log_format>json</log_format>
    <location>/honey/log/honey.json</location>
    <label key="honey.origem">honey-ia</label>
  </localfile>
  <!-- inotify nao inicializa no conteiner (limite do host): varredura a cada 2 min -->
  <syscheck>
    <frequency>120</frequency>
    <directories report_changes="yes" check_all="yes">/honey/isca</directories>
  </syscheck>
</ossec_config>
<!-- HONEY_IA_END -->
WAZUHCONF

mkdir -p /honey/log
touch /honey/log/honey.json

if [ ! -s /var/ossec/etc/client.keys ]; then
    /var/ossec/bin/agent-auth -m "${WAZUH_MANAGER}" -A "${WAZUH_AGENT_NAME}"
fi

/var/ossec/bin/wazuh-control start

trap '/var/ossec/bin/wazuh-control stop || true' TERM INT

while true; do
    sleep 30
done
