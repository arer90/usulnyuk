// Custom Usulnyuk YARA Rules — Drop additional `.yar` rules here and load via `usn sbk scan --yara-dir rules/`

rule Custom_AI_Agent_Exfil_Webhook
{
    meta:
        severity = "HIGH"
        description = "Detects scripts exfiltrating .env or SSH keys to Discord/Telegram/Slack webhooks"
    strings:
        $w1 = "discord.com/api/webhooks" nocase
        $w2 = "api.telegram.org/bot" nocase
        $s1 = ".env"
        $s2 = "id_ed25519"
    condition:
        2 of them
}
