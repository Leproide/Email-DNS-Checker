<?php
/**
 * Mail DNS Check
 * Copyright (C) 2026 Leproide
 * Author: https://github.com/Leproide
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

/**
 * maildns-check API
 * Single endpoint: POST JSON { domain, selectors?, resolver?, lang?, eml_b64? }
 * or multipart form with an optional 'eml' file.
 */

declare(strict_types=1);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');

// ---------- CONFIG ----------
const DEFAULT_RESOLVER = '1.1.1.1';
const DEFAULT_LANG     = 'en';      // language of API messages when none is requested/detected
const DIG_TIMEOUT      = 2;         // seconds per try
const DIG_TRIES        = 2;
const TIME_BUDGET      = 20.0;      // max seconds of DNS work per request (DoS guard)
const MAX_CONCURRENT   = 4;         // max analyses running at the same time, all clients (DoS guard)
const MAX_PER_IP       = 2;         // max analyses running at the same time for one client IP
const IP_BUCKETS       = 512;       // client IPs are hashed into this many lock buckets (bounds the lock files)
const RETRY_AFTER      = 5;         // seconds suggested to a client that got HTTP 429
const MAX_SELECTORS    = 100;
const MAX_EML_BYTES    = 5000000;   // 5 MB
const SPF_MAX_QUERIES  = 30;        // max TXT queries spent walking the SPF include tree

// Well-known DKIM selectors per provider, used when the user gives none.
const DEFAULT_SELECTORS = [
    // generic
    'default','mail','dkim','email','key1','smtp','dk',
    // Microsoft 365 / Exchange
    'selector1','selector2',
    // Google Workspace
    'google',
    // OVHcloud legacy MX Plan names. Current OVHcloud selectors embed the
    // service ID and cannot be listed (see ovh_dkim_hint()):
    //   MX Plan ovhmoNNNN-selectorN, Email Pro ovhempNNNN-selectorN,
    //   Exchange ovhexNNNN-selectorN (CNAME to *.dkim.mail.ovh.net).
    'ovhmo-selector-1','ovhmo-selector-2',
    // Fastmail (CNAME to *.dkim.fmhosted.com; mesmtp = domains hosted before 2018)
    'fm1','fm2','fm3','mesmtp',
    // Hostinger Email (CNAME to *.dkim.mail.hostinger.com)
    'hostingermail-a','hostingermail-b','hostingermail-c',
    // Apple iCloud
    'sig1',
    // ProtonMail
    'protonmail','protonmail2','protonmail3',
    // Zoho
    'zoho','zmail',
    // Mailchimp / Mandrill
    'k1','k2','k3','mandrill',
    // SendGrid / Twilio
    's1','s2','smtpapi','m1',
    // Mailgun
    'mg','pic','krs','mta',
    // Amazon SES
    'amazonses',
    // Postmark
    'pm',
    // Brevo / Sendinblue (brevo1/brevo2 = current CNAMEs; legacy TXT 'mail' is in the generic group)
    'brevo1','brevo2','mail1','mail2',
    // Mailjet
    'mailjet',
    // MailerLite (litesrv = new platform, ml = Classic)
    'litesrv','ml',
    // Constant Contact
    'ctct1','ctct2',
    // SendPulse
    'sendpulse',
    // Klaviyo branded sending domain (km = marketing, kt = transactional, kl/kl1/kl2 = legacy)
    'km1','km2','kt1','kt2','kl','kl1','kl2',
    // ActiveCampaign / ConvertKit / Drip
    'dkim2','ck1','drip',
    // Zendesk
    'zendesk1','zendesk2',
    // AWeber
    'aweber_key_a','aweber_key_b','aweber_key_c',
    // Cisco
    'cisco1','cisco2',
    // legacy
    's2048','s1024',
    // date-based (rotation)
    '20230601','20240101','20240601','20250101','20250601','20260101',
];

// ---------- I18N ----------
// API messages in Italian and English. Placeholders use sprintf syntax.
const MSG = [
    'err_only_post' => ['it' => 'Solo POST', 'en' => 'Only POST'],
    'err_bad_json'  => ['it' => 'JSON non valido', 'en' => 'Invalid JSON'],
    'err_domain'    => ['it' => 'Dominio mancante o non valido', 'en' => 'Missing or invalid domain'],
    'err_resolver'  => ['it' => 'Resolver non valido (IP atteso)', 'en' => 'Invalid resolver (IP address expected)'],
    'err_eml_big'   => ['it' => 'File EML troppo grande (max 5 MB)', 'en' => 'EML file too large (max 5 MB)'],
    'err_upload'    => ['it' => 'Caricamento del file EML non riuscito (codice %d). Se il file supera il limite del server (upload_max_filesize) riducilo o alza il limite.',
                        'en' => 'EML upload failed (code %d). If the file exceeds the server limit (upload_max_filesize), shrink it or raise the limit.'],
    'err_post_big'  => ['it' => 'Richiesta troppo grande per il server (post_max_size).', 'en' => 'Request too large for the server (post_max_size).'],
    'err_busy'      => ['it' => 'Troppe analisi in corso, riprova tra qualche secondo.', 'en' => 'Too many analyses in progress, retry in a few seconds.'],
    'err_busy_ip'   => ['it' => 'Hai già troppe analisi in corso dal tuo indirizzo, attendi che finiscano.', 'en' => 'Too many analyses already running from your address, wait for them to finish.'],
    'err_dig'       => ['it' => 'Impossibile eseguire dig sul server (comando mancante o proc_open disabilitato).',
                        'en' => 'Cannot run dig on the server (command missing or proc_open disabled).'],
    'err_resolver_down'   => ['it' => 'Il resolver DNS %s non risponde.', 'en' => 'DNS resolver %s is not answering.'],
    'err_resolver_status' => ['it' => 'Il resolver DNS %s ha risposto %s per il dominio: resolver non utilizzabile oppure DNS del dominio non funzionante (es. DNSSEC non valido).',
                              'en' => 'DNS resolver %s answered %s for the domain: resolver not usable, or the domain DNS is broken (e.g. invalid DNSSEC).'],

    'dns_error'     => ['it' => 'Query DNS fallita per %s (%s): risultato non determinabile, riprova.',
                        'en' => 'DNS query failed for %s (%s): result cannot be determined, retry.'],
    'dns_timeout'   => ['it' => 'nessuna risposta', 'en' => 'no answer'],
    'dns_budget'    => ['it' => 'tempo massimo superato', 'en' => 'time budget exceeded'],

    'mx_none'       => ['it' => 'Nessun record MX né indirizzo A/AAAA: il dominio non può ricevere posta.', 'en' => 'No MX record and no A/AAAA address: the domain cannot receive mail.'],
    'mx_null'       => ['it' => 'Null MX (RFC 7505): il dominio dichiara esplicitamente di non accettare posta.',
                        'en' => 'Null MX (RFC 7505): the domain explicitly declares that it does not accept mail.'],
    'mx_null_mixed' => ['it' => 'Null MX ("0 .") pubblicato insieme ad altri MX: configurazione non valida secondo RFC 7505 §3, il Null MX deve essere l\'unico record.',
                        'en' => 'Null MX ("0 .") published together with other MX records: invalid per RFC 7505 §3, the Null MX must be the only record.'],
    'mx_root_target' => ['it' => 'MX verso "." con preferenza %d: non è un Null MX valido, che richiede preferenza 0 (RFC 7505 §3). Il record non indica alcun server.',
                         'en' => 'MX pointing to "." with preference %d: not a valid Null MX, which requires preference 0 (RFC 7505 §3). The record names no server.'],
    'mx_implicit'    => ['it' => 'Nessun record MX, ma il dominio ha un indirizzo (A/AAAA): secondo RFC 5321 §5.1 i mittenti usano un MX implicito verso quell\'indirizzo. Verifica che quel server accetti davvero posta, oppure pubblica un MX esplicito (o un Null MX se il dominio non riceve posta).',
                         'en' => 'No MX record, but the domain has an address (A/AAAA): per RFC 5321 §5.1 senders use an implicit MX to that address. Check that this server really accepts mail, or publish an explicit MX (or a Null MX if the domain receives no mail).'],
    'mx_single'     => ['it' => 'Un solo MX: nessuna ridondanza in caso di failure del primario.', 'en' => 'Only one MX: no redundancy if the primary fails.'],

    'spf_multiple'  => ['it' => 'Più di un record SPF (v=spf1) presente. RFC 7208 vieta record multipli, gli MTA li considereranno PermError.',
                        'en' => 'More than one SPF record (v=spf1) found. RFC 7208 forbids multiple records, MTAs will treat them as PermError.'],
    'spf_none'      => ['it' => 'Nessun record SPF trovato per il dominio.', 'en' => 'No SPF record found for the domain.'],
    'spf_loop'      => ['it' => 'Loop nella catena di redirect SPF: %s già visitato.', 'en' => 'Loop in the SPF redirect chain: %s already visited.'],
    'spf_too_deep'  => ['it' => 'Catena di redirect SPF troppo profonda (oltre %d livelli).', 'en' => 'SPF redirect chain too deep (more than %d levels).'],
    'spf_redirect_no_spf' => ['it' => 'Redirect SPF a %s ma il target non ha record v=spf1 (PermError).', 'en' => 'SPF redirect to %s but the target has no v=spf1 record (PermError).'],
    'spf_redirect_multi'  => ['it' => 'Il target redirect %s ha più record v=spf1 (PermError).', 'en' => 'Redirect target %s has multiple v=spf1 records (PermError).'],
    'spf_lookups_over'    => ['it' => 'Superato il limite di 10 DNS lookup (%d, include annidati compresi): la valutazione termina in PermError per ogni mittente che non corrisponde a un meccanismo prima del 10° lookup (RFC 7208 §4.6.4). I mittenti elencati più avanti nel record verranno rifiutati.',
                              'en' => 'The limit of 10 DNS lookups is exceeded (%d, nested includes counted): evaluation ends in PermError for every sender not matched by a mechanism before the 10th lookup (RFC 7208 §4.6.4). Senders listed later in the record will fail.'],
    'spf_lookups_near'    => ['it' => 'Vicino al limite di 10 DNS lookup (%d/10, include annidati compresi). Considera flattening.',
                              'en' => 'Close to the limit of 10 DNS lookups (%d/10, nested includes counted). Consider flattening.'],
    'spf_lookups_capped'  => ['it' => 'Albero degli include SPF troppo grande: conteggio dei lookup interrotto, il valore reale è maggiore o uguale a quello mostrato.',
                              'en' => 'SPF include tree too large: lookup count stopped, the real value is greater than or equal to the one shown.'],
    'spf_include_no_spf'  => ['it' => 'include:%s punta a un dominio senza record v=spf1 (PermError).', 'en' => 'include:%s points to a domain without a v=spf1 record (PermError).'],
    'spf_include_loop'    => ['it' => 'Loop negli include SPF: %s include sé stesso (PermError).', 'en' => 'Loop in SPF includes: %s includes itself (PermError).'],
    'spf_include_macro'   => ['it' => 'Il termine SPF verso "%s" usa macro o un nome non risolvibile staticamente: contato come 1 lookup, contenuto non analizzato.',
                              'en' => 'The SPF term targeting "%s" uses macros or a name that cannot be resolved statically: counted as 1 lookup, content not analysed.'],
    'spf_include_unresolved' => ['it' => 'Impossibile risolvere il record SPF di %s (errore DNS): conteggio dei lookup incompleto.',
                                 'en' => 'Cannot resolve the SPF record of %s (DNS error): lookup count is incomplete.'],
    'spf_after_all' => ['it' => 'Termini dopo il primo "all" (%s): non vengono mai valutati (RFC 7208 §5.1), il primo "all" corrisponde a qualsiasi IP.',
                        'en' => 'Terms after the first "all" (%s): they are never evaluated (RFC 7208 §5.1), the first "all" matches any IP.'],
    'spf_plus_all'  => ['it' => 'Qualificatore "+all" presente: chiunque può inviare email per il dominio. Configurazione INSICURA.',
                        'en' => 'Qualifier "+all" present: anyone can send mail for the domain. INSECURE configuration.'],
    'spf_neutral_all' => ['it' => 'Qualificatore "?all" (neutral): nessuna policy effettiva.', 'en' => 'Qualifier "?all" (neutral): no effective policy.'],
    'spf_no_all_redirect' => ['it' => 'Manca "all" anche nel record effettivo dopo il redirect: per i mittenti non elencati il risultato predefinito è neutral (RFC 7208 §4.7), come con ?all.',
                              'en' => '"all" is missing even in the effective record after the redirect: for unlisted senders the default result is neutral (RFC 7208 §4.7), as with ?all.'],
    'spf_no_all'    => ['it' => 'Manca il meccanismo "all": per i mittenti non elencati il risultato predefinito è neutral (RFC 7208 §4.7), come con ?all. Nessuna protezione contro lo spoofing.',
                        'en' => 'The "all" mechanism is missing: for unlisted senders the default result is neutral (RFC 7208 §4.7), as with ?all. No protection against spoofing.'],
    'spf_via_redirect' => ['it' => 'Policy SPF risolta tramite redirect a %s. Il meccanismo "all" non va aggiunto nel record locale, perché il redirect delega l\'intera policy al target.',
                           'en' => 'SPF policy resolved through a redirect to %s. Do not add "all" to the local record: the redirect delegates the whole policy to the target.'],

    'dmarc_conflict' => ['it' => 'CONFLITTO: presenti SIA CNAME SIA TXT sulla stessa label _dmarc. RFC 1034 vieta CNAME coesistente con altri record sullo stesso owner. I resolver autoritativi rifiuteranno la zona o ignoreranno uno dei due. Configurazione da correggere SUBITO.',
                         'en' => 'CONFLICT: both a CNAME and a TXT record exist on the same _dmarc label. RFC 1034 forbids a CNAME next to other records on the same owner. Authoritative servers will reject the zone or ignore one of them. Fix this configuration NOW.'],
    'dmarc_cname_no_record' => ['it' => 'Il CNAME punta a %s ma non restituisce alcun record v=DMARC1 valido.', 'en' => 'The CNAME points to %s but no valid v=DMARC1 record is returned.'],
    'dmarc_none'     => ['it' => 'Nessun record DMARC trovato (né TXT né CNAME su _dmarc).', 'en' => 'No DMARC record found (neither TXT nor CNAME on _dmarc).'],
    'dmarc_multiple' => ['it' => 'Più record DMARC presenti. RFC 7489 prevede un solo record, gli MTA ignoreranno tutti.', 'en' => 'Multiple DMARC records found. RFC 7489 allows a single record, MTAs will ignore all of them.'],
    'dmarc_p_none'   => ['it' => 'Policy p=none: solo monitoring, NON blocca le mail di phishing. Pianifica passaggio a quarantine/reject.',
                         'en' => 'Policy p=none: monitoring only, it does NOT block phishing mail. Plan the move to quarantine/reject.'],
    'dmarc_p_quarantine' => ['it' => 'Policy p=quarantine: protezione media. Per il massimo, considera p=reject.', 'en' => 'Policy p=quarantine: medium protection. For the maximum, consider p=reject.'],
    'dmarc_pct'      => ['it' => 'pct=%d è un tag di RFC 7489 rimosso da RFC 9989: i destinatari aggiornati lo ignorano e applicano la policy a tutti i messaggi, quelli RFC 7489 solo al %d%%. Comportamento non uniforme: rimuovi pct.',
                         'en' => 'pct=%d is an RFC 7489 tag removed by RFC 9989: up-to-date receivers ignore it and apply the policy to every message, RFC 7489 receivers only to %d%%. Inconsistent behaviour: remove pct.'],
    'dmarc_test_mode' => ['it' => 't=y (modalità test, RFC 9989 §4.7): il dominio chiede ai destinatari di non applicare la policy pubblicata ma quella di un livello inferiore (%s -> %s). La disposizione finale resta a discrezione del destinatario.',
                          'en' => 't=y (test mode, RFC 9989 §4.7): the domain asks receivers not to apply the published policy but the one a level lower (%s -> %s). The final disposition is up to the receiver.'],
    'dmarc_exists_unknown' => ['it' => 'Errore DNS nel verificare se %s esiste: la policy applicabile è %s=%s se esiste, %s=%s se non esiste. Policy non determinabile, riprova.',
                               'en' => 'DNS error while checking whether %s exists: the applicable policy is %s=%s if it exists, %s=%s if it does not. Policy undetermined, retry.'],
    'dmarc_inherited_bad' => ['it' => '_dmarc.%s non ha un record proprio: si usa il record di _dmarc.%s (DNS Tree Walk, RFC 9989), che però non è valido (vedi sopra).',
                              'en' => '_dmarc.%s has no record of its own: the record of _dmarc.%s is used (DNS Tree Walk, RFC 9989), but it is invalid (see above).'],
    'dmarc_no_rua'   => ['it' => 'Manca il tag rua=, non riceverai i report aggregati, impossibile monitorare.', 'en' => 'Tag rua= is missing: you will not receive aggregate reports, monitoring is impossible.'],
    'dmarc_inherited' => ['it' => '_dmarc.%s non ha un record proprio: si applica la policy ereditata da _dmarc.%s (DNS Tree Walk, RFC 9989), tag %s=%s.',
                          'en' => '_dmarc.%s has no record of its own: the policy inherited from _dmarc.%s applies (DNS Tree Walk, RFC 9989), tag %s=%s.'],
    'dmarc_bad_version' => ['it' => 'Record ignorato su %s: il tag v= deve essere il primo e valere esattamente "DMARC1" (maiuscolo, RFC 9989 §4.7): %s',
                            'en' => 'Record ignored on %s: the v= tag must come first and be exactly "DMARC1" (upper case, RFC 9989 §4.7): %s'],
    'dmarc_tag_invalid' => ['it' => 'Valore non valido per %s=%s (ammessi: none, quarantine, reject).',
                            'en' => 'Invalid value for %s=%s (allowed: none, quarantine, reject).'],
    'dmarc_fallback_none' => ['it' => 'Record DMARC non valido ma con un rua valido: i destinatari lo trattano come p=none (RFC 9989 §4.10.1), quindi NESSUNA protezione effettiva.',
                              'en' => 'Invalid DMARC record with a valid rua: receivers treat it as p=none (RFC 9989 §4.10.1), so there is NO effective protection.'],
    'dmarc_not_applied' => ['it' => 'Record DMARC non valido e senza un URI rua valido: i destinatari non applicano DMARC (RFC 9989 §4.10.1).',
                            'en' => 'Invalid DMARC record without a valid rua URI: receivers do not apply DMARC (RFC 9989 §4.10.1).'],
    'dmarc_rua_invalid' => ['it' => 'Il tag rua non contiene alcun URI valido (es. mailto:report@dominio): nessun report verrà inviato.',
                            'en' => 'The rua tag contains no valid URI (e.g. mailto:report@domain): no report will be sent.'],
    'dmarc_sp_inherit' => ['it' => 'sp= non specificato: i sottodomini ereditano da p=reject.', 'en' => 'sp= not set: subdomains inherit p=reject.'],
    'dmarc_strict'   => ['it' => 'Allineamento strict (adkim/aspf=s) attivo, più severo del default relaxed.', 'en' => 'Strict alignment (adkim/aspf=s) enabled, stricter than the relaxed default.'],

    'dkim_revoked'   => ['it' => 'Chiave REVOCATA (p= vuoto, RFC 6376 §3.6.1): le firme fatte con questo selettore non sono più verificabili. Normale per un vecchio selettore dopo una rotazione; se non serve più il record si può rimuovere.',
                         'en' => 'Key REVOKED (empty p=, RFC 6376 §3.6.1): signatures made with this selector can no longer be verified. Normal for an old selector after a rotation; the record can be removed if no longer needed.'],
    'dkim_revoked_used' => ['it' => 'Chiave REVOCATA (p= vuoto) ma il messaggio caricato è firmato proprio con questo selettore: la verifica DKIM fallisce presso i destinatari. Attiva un nuovo selettore sul server di invio o ripubblica la chiave.',
                            'en' => 'Key REVOKED (empty p=) but the uploaded message is signed with this very selector: DKIM verification fails at the recipients. Enable a new selector on the sending server or publish the key again.'],
    'dkim_testing'   => ['it' => 'Flag t=y: DKIM in modalità testing, i verifier devono ignorare i failure.', 'en' => 'Flag t=y: DKIM in testing mode, verifiers must ignore failures.'],
    'dkim_1024'      => ['it' => 'Chiave RSA da %d bit: funzionante ma 2048 raccomandato.', 'en' => '%d-bit RSA key: it works, but 2048 is recommended.'],
    'dkim_bad_key'   => ['it' => 'Il valore di p= non è base64 valido: la chiave non è utilizzabile.', 'en' => 'The value of p= is not valid base64: the key cannot be used.'],
    'dkim_cname_no_key' => ['it' => 'CNAME presente ma nessuna chiave DKIM pubblicata sul target. Normale per il selettore inattivo di Microsoft 365 (verrà popolato alla prossima rotazione).',
                            'en' => 'CNAME present but no DKIM key is published at the target. Normal for the inactive Microsoft 365 selector (it gets populated at the next rotation).'],
    'dkim_wildcard'  => ['it' => 'Rilevato un record wildcard sotto _domainkey.%s: le risposte identiche al wildcard sono state scartate perché non sono selettori reali.',
                         'en' => 'A wildcard record was detected under _domainkey.%s: answers identical to the wildcard were discarded because they are not real selectors.'],
    'dkim_truncated' => ['it' => 'Tempo massimo di analisi superato: %d selettori non sono stati verificati.', 'en' => 'Analysis time budget exceeded: %d selectors were not checked.'],
    'dkim_dns_errors' => ['it' => '%d query DKIM non hanno avuto risposta dal resolver: l\'elenco dei selettori può essere incompleto.',
                          'en' => '%d DKIM queries got no answer from the resolver: the selector list may be incomplete.'],
    'dkim_ovh_hint'  => ['it' => 'Posta gestita da OVHcloud: i selettori DKIM di OVHcloud contengono l\'ID del servizio e non si possono indovinare (MX Plan: ovhmo<ID>-selector1/2 · Email Pro: ovhemp<ID>-selector1/2 · Exchange: ovhex<ID>-selector1/2). Copia i nomi dalla zona DNS o dallo Spazio Cliente (es. ovhemp1100299-selector1) nei selettori DKIM custom, oppure carica un .eml inviato a un destinatario esterno.',
                         'en' => 'Mail hosted by OVHcloud: OVHcloud DKIM selectors contain the service ID and cannot be guessed (MX Plan: ovhmo<ID>-selector1/2 · Email Pro: ovhemp<ID>-selector1/2 · Exchange: ovhex<ID>-selector1/2). Copy the names from the DNS zone or the Control Panel (e.g. ovhemp1100299-selector1) into the custom DKIM selectors, or upload an .eml sent to an external recipient.'],
    'dkim_ed25519_len' => ['it' => 'Chiave Ed25519 non valida: p= decodifica %d byte invece dei 32 previsti (RFC 8463 §4). La chiave non è utilizzabile.',
                           'en' => 'Invalid Ed25519 key: p= decodes to %d bytes instead of the required 32 (RFC 8463 §4). The key cannot be used.'],
    'dkim_rsa_unreadable' => ['it' => 'Chiave RSA non leggibile: p= non contiene una chiave pubblica RSA valida (né SubjectPublicKeyInfo né PKCS#1). La chiave non è utilizzabile.',
                              'en' => 'Unreadable RSA key: p= holds no valid RSA public key (neither SubjectPublicKeyInfo nor PKCS#1). The key cannot be used.'],
    'dkim_invalid_used' => ['it' => 'Il messaggio caricato è firmato con questo selettore ma la chiave pubblicata non è utilizzabile: la verifica DKIM fallisce presso i destinatari.',
                            'en' => 'The uploaded message is signed with this selector but the published key cannot be used: DKIM verification fails at the receivers.'],
    'dkim_record_invalid' => ['it' => 'Record DKIM non valido (RFC 6376 §3.6.1): %s. Il record viene ignorato dai verificatori.',
                              'en' => 'Invalid DKIM record (RFC 6376 §3.6.1): %s. Verifiers ignore the record.'],
    'dkim_r_dup'     => ['it' => 'tag "%s" ripetuto (RFC 6376 §3.2: l\'intera lista di tag non è valida)', 'en' => 'tag "%s" repeated (RFC 6376 §3.2: the whole tag list is invalid)'],
    'dkim_r_version' => ['it' => 'v= deve essere il primo tag e valere esattamente "DKIM1"', 'en' => 'v= must be the first tag and exactly "DKIM1"'],
    'dkim_r_ktype'   => ['it' => 'tipo di chiave k=%s non supportato (ammessi: rsa, ed25519)', 'en' => 'unsupported key type k=%s (allowed: rsa, ed25519)'],
    'dkim_rsa_short' => ['it' => 'Chiave RSA da %d bit: sotto i 1024 bit le firme non vanno considerate valide (RFC 8301 §3.2). La chiave non è utilizzabile.',
                         'en' => '%d-bit RSA key: signatures with RSA keys under 1024 bits must not be considered valid (RFC 8301 §3.2). The key cannot be used.'],
    'dkim_selectors_omitted' => ['it' => '%d selettori oltre il limite di %d non sono stati verificati: l\'assenza di chiavi non è conclusiva.',
                                 'en' => '%d selectors beyond the limit of %d were not checked: the absence of keys is not conclusive.'],
    'err_eml_b64'    => ['it' => 'eml_b64 non è base64 valido.', 'en' => 'eml_b64 is not valid base64.'],
    'dkim_no_active' => ['it' => 'Selettori trovati, ma nessuno ha una chiave attiva (revocata o non pubblicata).', 'en' => 'Selectors found, but none has an active key (revoked or not published).'],
];

$LANG = DEFAULT_LANG;

/** Translate a message key into the request language. */
function t(string $key, ...$args): string {
    global $LANG;
    $s = MSG[$key][$LANG] ?? MSG[$key]['en'] ?? $key;
    return $args ? vsprintf($s, $args) : $s;
}

/** Request language: explicit value > Accept-Language header > DEFAULT_LANG. */
function pick_lang($explicit): string {
    if (is_string($explicit)) {
        $e = strtolower(substr(trim($explicit), 0, 2));
        if ($e === 'it' || $e === 'en') return $e;
    }
    $al = (string)($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? '');
    foreach (explode(',', $al) as $part) {
        $p = strtolower(substr(trim($part), 0, 2));
        if ($p === 'it' || $p === 'en') return $p;
    }
    return DEFAULT_LANG;
}

// ---------- UTILS ----------
function bail(int $code, string $msg, array $extra = []): void {
    http_response_code($code);
    echo json_encode(['error' => $msg] + $extra, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function ends_with(string $s, string $suffix): bool {
    $l = strlen($suffix);
    return $l === 0 || ($l <= strlen($s) && substr($s, -$l) === $suffix);
}

function is_valid_domain(string $d): bool {
    if (strlen($d) > 253) return false;
    // last label: letters, or an IDNA A-label (xn--...) such as xn--p1ai (RFC 5890 §2.3.2.1)
    return (bool)preg_match('/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i', $d);
}

/**
 * DNS name as found inside SPF records (include:/redirect= targets): like a
 * domain, but labels may contain underscores (e.g. _spf.google.com). Labels
 * never start with "-", so the name is safe as a dig argument.
 */
function is_valid_dns_name(string $d): bool {
    if (strlen($d) > 253) return false;
    return (bool)preg_match('/^([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/i', $d);
}

/**
 * A selector must start with a letter or digit: besides being what RFC 6376
 * requires, it guarantees the name handed to dig can never start with "-"
 * and be parsed as a command-line option.
 */
/**
 * Normalize a selector typed or pasted by the user: accepts the full record
 * name copied from a DNS panel ("sel._domainkey" or "sel._domainkey.example.com")
 * and keeps only the selector part.
 */
function normalize_selector(string $s): string {
    $s = trim($s);
    return (string)preg_replace('/\._domainkey(\..*)?\.?$/i', '', $s);
}

function is_valid_selector(string $s): bool {
    return (bool)preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_\-\.]{0,62}$/', $s);
}

function is_valid_resolver(string $r): bool {
    return (bool)filter_var($r, FILTER_VALIDATE_IP);
}

function worst_status(array $issues): string {
    foreach ($issues as $i) if ($i['level'] === 'critical') return 'critical';
    foreach ($issues as $i) if ($i['level'] === 'warning')  return 'warning';
    return 'ok';
}

// ---------- DoS GUARDS ----------
$T_START = microtime(true);

/** Seconds of DNS work still allowed for this request. */
function budget_left(): float {
    global $T_START;
    return TIME_BUDGET - (microtime(true) - $T_START);
}

/**
 * Takes one of $max slots named $name using non-blocking file locks.
 * Returns the lock handle (kept open until the script ends, the lock is
 * released automatically even if the script dies), true when locking is not
 * available on this host (no limit applied), or null when all slots are busy.
 */
function acquire_slot(string $name, int $max) {
    $dir = sys_get_temp_dir();
    $opened = false;
    for ($i = 0; $i < $max; $i++) {
        $fh = @fopen($dir.'/maildns-check-'.$name.'-'.$i.'.lock', 'c');
        if ($fh === false) continue;
        $opened = true;
        if (flock($fh, LOCK_EX | LOCK_NB)) return $fh;
        fclose($fh);
    }
    return $opened ? null : true;
}

/**
 * Lock bucket of the client, for the per-IP limit; null when the address is
 * unknown (CLI). Only REMOTE_ADDR is used: X-Forwarded-For can be forged by
 * the client. IPv6 clients are grouped by /64, since one host owns the whole
 * prefix. Hashing into IP_BUCKETS buckets keeps the number of lock files
 * bounded; two addresses in the same bucket simply share the limit.
 */
function client_bucket(): ?string {
    $bin = @inet_pton((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    if ($bin === false) return null;
    if (strlen($bin) === 16) {
        $bin = (substr($bin, 0, 12) === str_repeat("\0", 10)."\xff\xff")
            ? substr($bin, 12)      // IPv4-mapped IPv6
            : substr($bin, 0, 8);   // /64 prefix
    }
    return (string)(crc32($bin) % IP_BUCKETS);
}

// ---------- DNS ----------
/** Failed queries of this request: [['name'=>..., 'type'=>..., 'error'=>...], ...] */
$DNS_ERRORS = [];

/**
 * Runs one dig query and returns
 *   ['ok'=>bool, 'status'=>'NOERROR'|'NXDOMAIN'|..., 'error'=>'', 'records'=>[['owner','type','rdata'],...]]
 *
 * - arguments are passed to proc_open as an array: no shell, no injection;
 * - 'ok' is true only when the resolver really answered (NOERROR/NXDOMAIN):
 *   timeouts, SERVFAIL/REFUSED and a missing dig are reported as errors and
 *   never mistaken for "record not found";
 * - the full answer section is parsed (not `+short`), so a CNAME can be told
 *   apart from the TXT reached through it;
 * - answers are cached per request.
 */
function dig_query(string $resolver, string $type, string $name): array {
    global $DNS_ERRORS;
    static $cache = [];
    $key = $type.'|'.strtolower($name);
    if (isset($cache[$key])) return $cache[$key];

    $res = ['ok' => false, 'status' => '', 'error' => '', 'records' => []];
    $fail = function (string $err) use (&$res, $name, $type): array {
        global $DNS_ERRORS;
        $res['error'] = $err;
        $DNS_ERRORS[] = ['name' => $name, 'type' => $type, 'error' => $err];
        return $res;
    };

    if (budget_left() <= 0) return $fail('budget'); // not cached on purpose

    if (!function_exists('proc_open')) return $cache[$key] = $fail('exec');
    $cmd = [
        'dig', '@'.$resolver, '+noall', '+comments', '+answer',
        '+time='.DIG_TIMEOUT, '+tries='.DIG_TRIES,
        $type, $name,
    ];
    // stderr goes to a pipe too (not to a /dev/null file): opening a file
    // here fails under open_basedir and would make every query fail.
    $desc = [1 => ['pipe', 'w'], 2 => ['pipe', 'w']];
    $proc = @proc_open($cmd, $desc, $pipes);
    if (!is_resource($proc)) return $cache[$key] = $fail('exec');
    $out = (string)stream_get_contents($pipes[1]);
    stream_get_contents($pipes[2]); // drained and discarded
    fclose($pipes[1]);
    fclose($pipes[2]);
    $exit = proc_close($proc);

    if ($exit === 127 || $exit === 126) return $cache[$key] = $fail('exec');

    if (!preg_match('/->>HEADER<<-.*?status:\s*([A-Z0-9]+)/', $out, $m)) {
        // no DNS header at all: the resolver never answered
        return $cache[$key] = $fail('timeout');
    }
    $res['status'] = $m[1];
    if ($m[1] !== 'NOERROR' && $m[1] !== 'NXDOMAIN') {
        return $cache[$key] = $fail($m[1]);
    }
    $res['ok'] = true;

    // NXDOMAIN answers are parsed too: a CNAME whose target does not exist
    // comes back as NXDOMAIN with the CNAME in the answer section.
    foreach (explode("\n", $out) as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === ';') continue;
        // format: owner TTL CLASS TYPE rdata...
        if (preg_match('/^(\S+)\s+\d+\s+IN\s+(\S+)\s+(.+)$/i', $line, $mm)) {
            $res['records'][] = [
                'owner' => rtrim(strtolower($mm[1]), '.'),
                'type'  => strtoupper($mm[2]),
                'rdata' => trim($mm[3]),
            ];
        }
    }
    return $cache[$key] = $res;
}

/** Human readable reason of a failed query. */
function dns_reason(string $err): string {
    if ($err === 'timeout') return t('dns_timeout');
    if ($err === 'budget')  return t('dns_budget');
    return $err;
}

function dns_fail_issue(string $name, array $q): array {
    return ['level' => 'critical', 'msg' => t('dns_error', $name, dns_reason($q['error']))];
}

/**
 * TXT rdata as printed by dig ("part one" "part two"): joins the segments
 * and undoes the presentation escapes (\" \\ \DDD).
 */
function txt_value(string $rdata): string {
    if (!preg_match_all('/"((?:[^"\\\\]|\\\\.)*)"/', $rdata, $m)) return $rdata;
    $joined = implode('', $m[1]);
    return (string)preg_replace_callback('/\\\\(\d{3}|.)/', function ($x) {
        return (strlen($x[1]) === 3 && ctype_digit($x[1])) ? chr((int)$x[1] & 0xFF) : $x[1];
    }, $joined);
}

/** All TXT values of an answer (whatever their owner, i.e. CNAMEs are followed). */
function txt_values(array $q): array {
    $out = [];
    foreach ($q['records'] as $r) if ($r['type'] === 'TXT') $out[] = txt_value($r['rdata']);
    return $out;
}

// ---------- SPF ----------
function spf_records(string $resolver, string $domain): array {
    $q   = dig_query($resolver, 'TXT', $domain);
    $txt = txt_values($q);
    $spf = [];
    foreach ($txt as $r) if (preg_match('/^v=spf1(\s|$)/i', $r)) $spf[] = $r;
    return ['ok' => $q['ok'], 'error' => $q['error'], 'txt' => $txt, 'spf' => $spf];
}

/**
 * Counts the DNS lookups an SPF evaluation of $record needs (RFC 7208 §4.6.4):
 * include, a, mx, ptr, exists and redirect each cost one, and the terms of
 * every included/redirected record count too, recursively.
 * $path holds the domains on the current branch (loop detection).
 */
function spf_count_lookups(string $resolver, string $record, array $path, int $depth, array &$ctx): int {
    $n = 0;
    $hasAll = false;
    $redirect = null;
    $tokens = preg_split('/\s+/', trim($record)) ?: [];
    array_shift($tokens); // v=spf1
    foreach ($tokens as $t) {
        if ($t === '') continue;
        $bare = strtolower(ltrim($t, '+-~?'));
        // RFC 7208 §5.1: "all" matches every IP, evaluation never goes past it
        if ($bare === 'all') { $hasAll = true; break; }
        // a, a:host, a/24, a:host/24 (same for mx), ptr, ptr:host, exists:host
        if (preg_match('/^(a|mx)([:\/].*)?$/', $bare) || preg_match('/^ptr(:.*)?$/', $bare) || strpos($bare, 'exists:') === 0) {
            $n++;
            continue;
        }
        if (preg_match('/^include:(.+)$/', $bare, $m)) {
            $n++;
            $n += spf_follow($resolver, $m[1], $path, $depth, $ctx, true);
            continue;
        }
        if (preg_match('/^redirect=(.+)$/', $bare, $m)) $redirect = $m[1];
    }
    // redirect= is only evaluated when no mechanism matched, i.e. never if "all" is present
    if ($redirect !== null && !$hasAll) {
        $n++;
        $n += spf_follow($resolver, $redirect, $path, $depth, $ctx, false);
    }
    return $n;
}

function spf_follow(string $resolver, string $target, array $path, int $depth, array &$ctx, bool $isInclude): int {
    $target = rtrim($target, '.');
    $note = function (string $level, string $key) use (&$ctx, $target, $isInclude): void {
        // problems on the redirect chain are already reported by analyze_spf()
        if ($isInclude) $ctx['notes'][$key.'|'.$target] = ['level' => $level, 'msg' => t($key, $target)];
    };
    if (strpos($target, '%') !== false || !is_valid_dns_name($target)) { $note('info', 'spf_include_macro'); return 0; }
    if (isset($path[$target])) { $note('critical', 'spf_include_loop'); return 0; }
    if ($depth >= 10 || $ctx['queries'] >= SPF_MAX_QUERIES) { $ctx['capped'] = true; return 0; }
    $ctx['queries']++;
    $r = spf_records($resolver, $target);
    if (!$r['ok']) { $ctx['notes']['unres|'.$target] = ['level' => 'warning', 'msg' => t('spf_include_unresolved', $target)]; return 0; }
    if ($isInclude) $ctx['includes'][$target] = true;
    if (!$r['spf']) { $note('critical', 'spf_include_no_spf'); return 0; }
    $path[$target] = true;
    return spf_count_lookups($resolver, $r['spf'][0], $path, $depth + 1, $ctx);
}

// Follows the redirect= modifier (RFC 7208 §6.1): redirect delegates the WHOLE
// policy to the target, so "all" is not needed in the local record and the
// effective "all" is the one of the final target.
function analyze_spf(string $resolver, string $domain): array {
    $first = spf_records($resolver, $domain);
    $txt = $first['txt'];
    $spf = $first['spf'];

    $res = [
        'found'         => count($spf) > 0,
        'records'       => $spf,
        'all_txt'       => $txt,
        'issues'        => [],
        'lookups'       => 0,
        'lookups_capped'=> false,
        'includes'      => [],
        'mechanisms'    => [],
        'all_qualifier' => null,
        'redirect_chain'=> [],
        'effective_record' => null,
        'effective_domain' => null,
        'has_redirect'  => false,
        'status'        => 'unknown',
    ];

    if (!$first['ok']) {
        $res['issues'][] = dns_fail_issue($domain, $first);
        return $res; // status stays 'unknown'
    }
    if (count($spf) > 1) {
        $res['issues'][] = ['level'=>'critical','msg'=>t('spf_multiple')];
    }
    if (count($spf) === 0) {
        $res['issues'][] = ['level'=>'critical','msg'=>t('spf_none')];
        $res['status'] = 'critical';
        return $res;
    }

    $localMechs     = []; // mechanisms of the LOCAL record (queried domain)
    $effectiveMechs = []; // mechanisms of the EFFECTIVE record (after redirects)
    $effectiveAll   = null;
    $effectiveRec   = $spf[0];
    $effectiveDom   = $domain;
    $currentRec     = $spf[0];
    $currentDom     = $domain;
    $chain          = [];
    $visited        = [strtolower($domain) => true];
    $hasRedirect    = false;
    $maxDepth       = 10;   // RFC 7208 §4.6.4: redirect= counts toward the 10-lookup limit

    for ($depth = 0; $depth <= $maxDepth; $depth++) {
        $tokens = preg_split('/\s+/', trim($currentRec)) ?: [];
        array_shift($tokens); // v=spf1

        $localAll      = null;
        $localRedirect = null;
        $currentRecMechs = [];
        $afterAll      = []; // mechanisms after the first "all": never evaluated

        foreach ($tokens as $t) {
            if ($t === '') continue;
            $currentRecMechs[] = $t;
            $bare  = ltrim($t, '+-~?');
            $lower = strtolower($bare);

            if ($localAll !== null) {
                // modifiers (name=value) are not evaluated in order, mechanisms are
                if (!preg_match('/^[a-z][a-z0-9_.\-]*=/i', $bare)) $afterAll[] = $t;
                continue;
            }
            if ($lower === 'all') {
                // RFC 7208 §5.1: the FIRST "all" matches any IP and ends the evaluation
                $localAll = ($t[0] === '+' || $t[0] === '-' || $t[0] === '~' || $t[0] === '?') ? $t[0] : '+';
                continue;
            }
            if (preg_match('/^redirect=(.+)$/i', $bare, $m)) {
                $localRedirect = rtrim(strtolower($m[1]), '.');
            }
        }

        if ($depth === 0) $localMechs = $currentRecMechs;
        $effectiveMechs = $currentRecMechs;

        if ($afterAll) {
            $res['issues'][] = ['level'=>'warning','msg'=>t('spf_after_all', implode(' ', $afterAll))];
        }

        // "all" found: this is the effective record
        if ($localAll !== null) {
            $effectiveAll = $localAll;
            $effectiveRec = $currentRec;
            $effectiveDom = $currentDom;
            break;
        }

        // no "all" and no redirect: the record ends without a policy
        if ($localRedirect === null) {
            $effectiveRec = $currentRec;
            $effectiveDom = $currentDom;
            break;
        }

        // follow the redirect
        $hasRedirect = true;
        if (isset($visited[$localRedirect])) {
            $res['issues'][] = ['level'=>'critical','msg'=>t('spf_loop', $localRedirect)];
            break;
        }
        if ($depth === $maxDepth) {
            $res['issues'][] = ['level'=>'critical','msg'=>t('spf_too_deep', $maxDepth)];
            break;
        }
        $visited[$localRedirect] = true;

        if (!is_valid_dns_name($localRedirect)) {
            $res['issues'][] = ['level'=>'info','msg'=>t('spf_include_macro', $localRedirect)];
            break;
        }
        $next = spf_records($resolver, $localRedirect);
        if (!$next['ok']) {
            $res['issues'][] = dns_fail_issue($localRedirect, $next);
            break;
        }
        $nextSpf = $next['spf'];

        $chain[] = [
            'from'    => $currentDom,
            'to'      => $localRedirect,
            'record'  => $nextSpf[0] ?? null,
            'found'   => count($nextSpf) > 0,
            'multiple'=> count($nextSpf) > 1,
        ];

        if (count($nextSpf) === 0) {
            $res['issues'][] = ['level'=>'critical','msg'=>t('spf_redirect_no_spf', $localRedirect)];
            break;
        }
        if (count($nextSpf) > 1) {
            $res['issues'][] = ['level'=>'critical','msg'=>t('spf_redirect_multi', $localRedirect)];
        }

        $currentDom   = $localRedirect;
        $currentRec   = $nextSpf[0];
        $effectiveRec = $currentRec;
        $effectiveDom = $currentDom;
    }

    // DNS lookup count over the whole evaluation tree (nested includes and redirects)
    $ctx = ['notes' => [], 'queries' => 0, 'capped' => false, 'includes' => []];
    $totalLookups = spf_count_lookups($resolver, $spf[0], [strtolower($domain) => true], 0, $ctx);
    foreach ($ctx['notes'] as $n) $res['issues'][] = $n;

    $res['lookups']             = $totalLookups;
    $res['lookups_capped']      = $ctx['capped'];
    $res['includes']            = array_keys($ctx['includes']);
    $res['mechanisms']          = $localMechs;
    $res['effective_mechanisms']= $hasRedirect ? $effectiveMechs : null;
    $res['mechanisms_count']    = count($effectiveMechs);
    $res['all_qualifier']       = $effectiveAll;
    $res['redirect_chain']      = $chain;
    $res['has_redirect']        = $hasRedirect;
    $res['effective_record']    = $hasRedirect ? $effectiveRec : null;
    $res['effective_domain']    = $hasRedirect ? $effectiveDom : null;

    if ($ctx['capped']) {
        $res['issues'][] = ['level'=>'warning','msg'=>t('spf_lookups_capped')];
    }
    if ($totalLookups > 10) {
        $res['issues'][] = ['level'=>'critical','msg'=>t('spf_lookups_over', $totalLookups)];
    } elseif ($totalLookups >= 8) {
        $res['issues'][] = ['level'=>'warning','msg'=>t('spf_lookups_near', $totalLookups)];
    }

    if ($effectiveAll === '+') {
        $res['issues'][] = ['level'=>'critical','msg'=>t('spf_plus_all')];
    } elseif ($effectiveAll === '?') {
        $res['issues'][] = ['level'=>'warning','msg'=>t('spf_neutral_all')];
    } elseif ($effectiveAll === null) {
        $res['issues'][] = ['level'=>'warning','msg'=>t($hasRedirect ? 'spf_no_all_redirect' : 'spf_no_all')];
    } elseif ($hasRedirect) {
        $res['issues'][] = ['level'=>'info','msg'=>t('spf_via_redirect', $effectiveDom)];
    }

    $res['status'] = worst_status($res['issues']);
    return $res;
}

// ---------- DMARC ----------
/**
 * The single valid DMARC record of a TXT answer (RFC 9989 §4.10 steps 2/6):
 * records not starting with v=DMARC1 are ignored, several records = none.
 */
function dmarc_valid_record(array $q): ?string {
    $recs = array_values(array_filter(txt_values($q), 'dmarc_record_valid'));
    return count($recs) === 1 ? $recs[0] : null;
}

/**
 * True for a valid DMARC record (RFC 9989 §4.7-4.8): the FIRST tag must be
 * v=DMARC1, value case-sensitive and exact (DMARC10, dmarc1 are invalid);
 * whitespace (SP/HTAB) is allowed around "=". Used for direct, CNAME-delegated
 * and tree-walk records alike.
 */
function dmarc_record_valid(string $txt): bool {
    $first = trim(explode(';', $txt, 2)[0], " \t");
    return (bool)preg_match('/^[vV][ \t]*=[ \t]*DMARC1$/', $first);
}

/** True for a TXT that is meant as a DMARC record (valid or not): used only for diagnostics. */
function dmarc_record_like(string $txt): bool {
    return (bool)preg_match('/^[ \t]*v[ \t]*=[ \t]*dmarc/i', $txt);
}

/** True when the rua tag holds at least one valid URI (scheme:..., mailto: needs an address). */
function dmarc_rua_valid(string $rua): bool {
    foreach (explode(',', $rua) as $u) {
        $u = trim(preg_replace('/!\d+[kmgt]?$/i', '', trim($u)));   // drop the optional size limit
        if (!preg_match('/^([a-z][a-z0-9+.\-]*):(\S+)$/i', $u, $m)) continue;
        // mailto: needs a real address local@domain (RFC 6068 §2), "mailto:@" is not one
        if (strtolower($m[1]) === 'mailto' && !preg_match('/^[^@\s?]+@[^@\s?]+(\?.*)?$/', $m[2])) continue;
        return true;
    }
    return false;
}

function dmarc_parse_tags(string $record): array {
    $tags = [];
    foreach (explode(';', $record) as $part) {
        $part = trim($part);
        if ($part === '' || strpos($part, '=') === false) continue;
        [$k, $v] = array_map('trim', explode('=', $part, 2));
        $tags[strtolower($k)] = $v;
    }
    return $tags;
}

/**
 * DNS Tree Walk (RFC 9989 §4.10). Queries _dmarc.<name> from $start upwards:
 * a name with 8 or more labels is first shortened to 7 labels, then one label
 * is removed at a time down to the TLD. Stops at a record carrying psd=.
 *
 * @return array{records: array<string,string>, error: ?array}
 *   records: domain => valid record, longest name first;
 *   error:   [name, query] of the first temporary DNS failure (walk aborted)
 */
function dmarc_tree_walk(string $resolver, string $start): array {
    $labels = explode('.', strtolower(rtrim($start, '.')));
    $out = ['records' => [], 'error' => null];
    $first = true;
    while ($labels) {
        $dom = implode('.', $labels);
        $q = dig_query($resolver, 'TXT', '_dmarc.'.$dom);
        if (!$q['ok']) { $out['error'] = ['_dmarc.'.$dom, $q]; return $out; }
        $rec = dmarc_valid_record($q);
        if ($rec !== null) {
            $out['records'][$dom] = $rec;
            // RFC 9989 §4.10 steps 2/6: stop only on psd=y or psd=n (psd=u continues)
            $psd = strtolower(dmarc_parse_tags($rec)['psd'] ?? '');
            if ($psd === 'y' || $psd === 'n') return $out;
        }
        // step 4: 8+ labels -> keep the right-most 7, otherwise drop one label
        if ($first && count($labels) >= 8) $labels = array_slice($labels, -7);
        else array_shift($labels);
        $first = false;
    }
    return $out;
}

/**
 * Organizational Domain of $domain (RFC 9989 §4.10.2), from a tree walk that
 * starts at $domain itself:
 *   1. a record with psd=n             -> that domain
 *   2. a record with psd=y (not $domain) -> the domain one label below it
 *   3. otherwise the record with the fewest labels
 *   none of the above                  -> $domain itself
 * Returns null when a temporary DNS error makes it undeterminable.
 */
function dmarc_org_domain(string $resolver, string $domain): ?string {
    static $cache = [];
    $domain = strtolower(rtrim($domain, '.'));
    if (array_key_exists($domain, $cache)) return $cache[$domain];
    $w = dmarc_tree_walk($resolver, $domain);
    if ($w['error'] !== null) return $cache[$domain] = null;
    $org = $domain;
    $fewest = null;
    foreach ($w['records'] as $dom => $rec) {           // longest name first
        $psd = strtolower(dmarc_parse_tags($rec)['psd'] ?? '');
        if ($psd === 'n') { $fewest = null; $org = $dom; break; }
        if ($psd === 'y' && $dom !== $domain) {
            $below = substr($domain, 0, -strlen('.'.$dom));
            $parts = explode('.', $below);
            $fewest = null;
            $org = end($parts).'.'.$dom;
            break;
        }
        $fewest = $dom;
    }
    if ($fewest !== null) $org = $fewest;
    return $cache[$domain] = $org;
}

// A single TXT query with the full answer section tells a valid delegation
// (`_dmarc CNAME -> TXT at the target`) from a real RFC 1034 conflict
// (CNAME + TXT on the same owner).
function analyze_dmarc(string $resolver, string $domain, ?bool $domainExists = true): array {
    $name   = '_dmarc.'.$domain;
    $nameLc = strtolower($name);

    $res = [
        'name'       => $name,
        'cname'      => [],
        'txt_all'    => [],
        'records'    => [],
        'managed_by' => null,   // txt | cname | both | inherited
        'tags'       => [],
        'policy_domain' => null,   // domain whose _dmarc record applies
        'inherited'     => false,  // true when found by the DNS Tree Walk
        'policy'        => null,   // applicable policy for $domain
        'policy_tag'    => null,   // p | sp | np | fallback (invalid record, acts as p=none)
        'applied'       => null,   // false: invalid record without valid rua -> DMARC not applied
        'test_mode'     => false,  // t=y: receivers asked to apply the policy one level lower
        'policy_effective' => null, // policy after t=y (one level lower), else = policy
        'issues'     => [],
        'status'     => 'unknown',
    ];

    $q = dig_query($resolver, 'TXT', $name);
    if (!$q['ok']) {
        $res['issues'][] = dns_fail_issue($name, $q);
        return $res; // status stays 'unknown'
    }

    $cnameTarget = null;   // target of the CNAME on $name (if any)
    $txtDirect   = [];     // TXT owned by $name (potential RFC 1034 conflict)
    $txtResolved = [];     // TXT reached through the CNAME chain
    $rawTxtAll   = [];

    foreach ($q['records'] as $rec) {
        if ($rec['type'] === 'CNAME' && $rec['owner'] === $nameLc) {
            $cnameTarget = rtrim(strtolower($rec['rdata']), '.');
        } elseif ($rec['type'] === 'TXT') {
            $val = txt_value($rec['rdata']);
            $rawTxtAll[] = $val;
            if ($rec['owner'] === $nameLc) $txtDirect[] = $val;
            else                           $txtResolved[] = $val;
        }
    }

    $hasCname      = $cnameTarget !== null;
    // records meant as DMARC (valid or not) are kept for the diagnosis
    $dmarcDirect   = array_values(array_filter($txtDirect,   'dmarc_record_like'));
    $dmarcResolved = array_values(array_filter($txtResolved, 'dmarc_record_like'));

    $res['cname']   = $hasCname ? [$cnameTarget] : [];
    $res['txt_all'] = $rawTxtAll;

    $local = [];   // local candidate records
    if ($hasCname && count($dmarcDirect) > 0) {
        // REAL RFC 1034 conflict: CNAME and TXT on the same owner
        $res['managed_by']        = 'both';
        $res['cname_target']      = $cnameTarget;
        $res['cname_resolved_txt']= $txtResolved;
        $res['issues'][]          = ['level'=>'critical','msg'=>t('dmarc_conflict')];
        $local = array_merge($dmarcDirect, $dmarcResolved);
    } elseif ($hasCname) {
        // CNAME -> TXT at the target: VALID configuration (delegated DMARC)
        $res['managed_by']         = 'cname';
        $res['cname_target']       = $cnameTarget;
        $res['cname_resolved_txt'] = $txtResolved;
        $local = $dmarcResolved;
        if (!array_filter($dmarcResolved, 'dmarc_record_valid')) {
            $res['issues'][] = ['level'=>'critical','msg'=>t('dmarc_cname_no_record', $cnameTarget)];
        }
    } elseif ($dmarcDirect) {
        $res['managed_by'] = 'txt';
        $local = $dmarcDirect;
    }

    // local diagnosis: wrong version, several records
    $validLocal = array_values(array_filter($local, 'dmarc_record_valid'));
    foreach ($local as $r) {
        if (!dmarc_record_valid($r)) $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_bad_version', $name, $r)];
    }
    if (count($validLocal) > 1) {
        // RFC 9989 §4.10 step 2: several records are all discarded
        $res['issues'][] = ['level'=>'critical','msg'=>t('dmarc_multiple')];
    }

    if (count($validLocal) === 1) {
        $res['records'] = $validLocal;
        $dmarc          = $validLocal;
    } else {
        // No usable record on the Author Domain: the local defects stay in the
        // diagnosis, the applicable policy is searched with the DNS Tree Walk
        // (RFC 9989 §4.10.1) towards the Organizational Domain / PSD record.
        if ($local) $res['local_records'] = $local;
        $labels = explode('.', strtolower($domain));
        $start  = count($labels) > 8 ? implode('.', array_slice($labels, -7)) : implode('.', array_slice($labels, 1));
        $walk   = $start !== '' ? dmarc_tree_walk($resolver, $start) : ['records' => [], 'error' => null];
        if ($walk['error'] !== null) {
            // temporary error: not the same thing as "no record". Status stays
            // unknown unless the LOCAL record already had a critical defect.
            $localCritical = worst_status($res['issues']) === 'critical';
            $res['issues'][] = dns_fail_issue($walk['error'][0], $walk['error'][1]);
            $res['status'] = $localCritical ? 'critical' : 'unknown';
            return $res;
        }
        $org = dmarc_org_domain($resolver, $domain);
        if ($org === null) {
            $res['issues'][] = ['level'=>'critical','msg'=>t('dns_error', '_dmarc', dns_reason('timeout'))];
            return $res;
        }
        // preference: Organizational Domain record, then PSD record (psd=y)
        $src = null;
        if (isset($walk['records'][$org])) {
            $src = $org;
        } else {
            foreach ($walk['records'] as $dom => $rec) {
                if (strtolower(dmarc_parse_tags($rec)['psd'] ?? '') === 'y') { $src = $dom; break; }
            }
        }
        if ($src === null) {
            if (worst_status($res['issues']) !== 'critical') {
                $res['issues'][] = ['level'=>'critical','msg'=>t('dmarc_none')];
            }
            $res['status'] = 'critical';
            return $res;
        }
        // cname / both keep their badge (and the conflict alert); otherwise inherited
        if ($res['managed_by'] === null || $res['managed_by'] === 'txt') $res['managed_by'] = 'inherited';
        $res['inherited']     = true;
        $res['policy_domain'] = $src;
        $res['policy_name']   = '_dmarc.'.$src;
        $res['org_domain']    = $org;
        $res['records']       = [$walk['records'][$src]];
        $dmarc                = $res['records'];
    }

    if (count($dmarc) >= 1) {
        $tags = dmarc_parse_tags($dmarc[0]);
        $res['tags'] = $tags;

        $p     = strtolower($tags['p']  ?? '');
        $sp    = strtolower($tags['sp'] ?? '');
        $np    = strtolower($tags['np'] ?? '');

        $rua   = $tags['rua'] ?? '';
        $okVal = ['none','quarantine','reject'];

        // RFC 9989 §4.10.1: no valid p, or an invalid sp/np, makes the record
        // unusable: with a valid rua the receiver acts as if p=none, without
        // one it applies no DMARC at all. Checked BEFORE choosing the tag.
        $bad = [];
        if (!in_array($p, $okVal, true))                $bad[] = ['p',  $tags['p']  ?? ''];
        if (isset($tags['sp']) && !in_array($sp, $okVal, true)) $bad[] = ['sp', $tags['sp']];
        if (isset($tags['np']) && !in_array($np, $okVal, true)) $bad[] = ['np', $tags['np']];

        if (!$res['inherited']) $res['policy_domain'] = $res['policy_domain'] ?? strtolower($domain);
        if ($bad) {
            foreach ($bad as [$k, $v]) $res['issues'][] = ['level'=>'critical','msg'=>t('dmarc_tag_invalid', $k, $v)];
            if (dmarc_rua_valid($rua)) {
                $tag = 'fallback';
                $res['policy'] = 'none';
                $res['issues'][] = ['level'=>'critical','msg'=>t('dmarc_fallback_none')];
            } else {
                $tag = null;
                $res['policy'] = null;
                $res['issues'][] = ['level'=>'critical','msg'=>t('dmarc_not_applied')];
            }
        } else {
            // own record -> p; inherited -> sp if the domain exists, np if it
            // does not (np falls back to sp), then p
            $tagExists  = $sp !== '' ? 'sp' : 'p';
            $tagMissing = $np !== '' ? 'np' : ($sp !== '' ? 'sp' : 'p');
            if (!$res['inherited'])         $tag = 'p';
            elseif ($domainExists === true) $tag = $tagExists;
            elseif ($domainExists === false) $tag = $tagMissing;
            elseif (strtolower($tags[$tagExists]) === strtolower($tags[$tagMissing])) $tag = $tagExists; // same either way
            else                            $tag = null;   // existence unknown and sp/np disagree
            $res['policy'] = $tag !== null ? strtolower($tags[$tag]) : null;
            if ($tag === null) {
                $res['undetermined'] = true;
                $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_exists_unknown', $domain, $tagExists, $tags[$tagExists], $tagMissing, $tags[$tagMissing])];
            }
        }
        $res['policy_tag'] = $tag;
        $res['applied']    = !empty($res['undetermined']) ? null : $res['policy'] !== null;
        if ($res['inherited'] && empty($res['undetermined'])) {
            $res['issues'][] = $bad
                ? ['level'=>'info','msg'=>t('dmarc_inherited_bad', $domain, $res['policy_domain'])]
                : ['level'=>'info','msg'=>t('dmarc_inherited', $domain, $res['policy_domain'], $tag, $res['policy'])];
        }
        // t=y (RFC 9989 §4.7): receivers are asked to apply the policy one level lower
        $res['test_mode'] = strtolower($tags['t'] ?? 'n') === 'y';
        $res['policy_effective'] = $res['policy'];
        if ($res['test_mode'] && $res['policy'] !== null) {
            $lower = ['reject' => 'quarantine', 'quarantine' => 'none', 'none' => 'none'][$res['policy']];
            $res['policy_effective'] = $lower;
            $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_test_mode', $res['policy'], $lower)];
        }
        $p = (string)$res['policy']; // the checks below judge the policy that applies here
        $pct   = isset($tags['pct']) ? (int)$tags['pct'] : 100;
        $adkim = strtolower($tags['adkim'] ?? 'r');
        $aspf  = strtolower($tags['aspf']  ?? 'r');

        if ($bad) {
            // already reported above (invalid tag + fallback / not applied)
        } elseif ($p === 'none') {
            $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_p_none')];
        } elseif ($p === 'quarantine') {
            $res['issues'][] = ['level'=>'info','msg'=>t('dmarc_p_quarantine')];
        }
        if ($pct < 100) {
            $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_pct', $pct, $pct)];
        }
        if ($rua === '') {
            $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_no_rua')];
        } elseif (!dmarc_rua_valid($rua)) {
            $res['issues'][] = ['level'=>'warning','msg'=>t('dmarc_rua_invalid')];
        }
        if (!$bad && !$res['inherited'] && $sp === '' && $p === 'reject') {
            $res['issues'][] = ['level'=>'info','msg'=>t('dmarc_sp_inherit')];
        }
        if ($adkim === 's' || $aspf === 's') {
            $res['issues'][] = ['level'=>'info','msg'=>t('dmarc_strict')];
        }
    }

    $res['status'] = worst_status($res['issues']);
    // policy not determinable: never "ok"
    if (!empty($res['undetermined']) && $res['status'] !== 'critical') $res['status'] = 'unknown';
    return $res;
}

// ---------- DKIM ----------
/**
 * Parses a TXT value as a DKIM key record (RFC 6376 §3.6.1).
 * Returns null when the text is not meant as a DKIM record (no p= tag, or a
 * v= of another protocol such as v=spf1): this keeps SPF/DMARC/verification
 * strings published by a wildcard from being reported as keys.
 * Otherwise returns the tag map; $tags['_invalid'] holds the reason when the
 * record is malformed and verifiers would ignore it:
 *   - a tag repeated (RFC 6376 §3.2: the whole tag list is invalid)
 *   - v= not the first tag, or not exactly "DKIM1" (case-sensitive)
 *   - k= other than rsa / ed25519
 */
function parse_dkim_record(string $txt): ?array {
    $tags = []; $order = []; $dup = null;
    foreach (explode(';', $txt) as $part) {
        $part = trim($part);
        if ($part === '' || strpos($part, '=') === false) continue;
        [$k, $v] = array_map('trim', explode('=', $part, 2));
        $k = strtolower($k);
        if (array_key_exists($k, $tags) && $dup === null) $dup = $k;
        $tags[$k] = $v;
        $order[] = $k;
    }
    if (!array_key_exists('p', $tags)) return null;
    if (isset($tags['v']) && strcasecmp($tags['v'], 'DKIM1') !== 0) return null;   // another protocol
    $tags['p'] = (string)preg_replace('/\s+/', '', $tags['p']);

    $why = null;
    if ($dup !== null) {
        $why = t('dkim_r_dup', $dup);
    } elseif (isset($tags['v']) && ($order[0] !== 'v' || $tags['v'] !== 'DKIM1')) {
        $why = t('dkim_r_version');
    } elseif (!in_array(strtolower($tags['k'] ?? 'rsa'), ['rsa', 'ed25519'], true)) {
        $why = t('dkim_r_ktype', $tags['k']);
    }
    if ($why !== null) $tags['_invalid'] = $why;
    return $tags;
}

/**
 * Minimal DER reader: element at $off -> [tag, contents, next offset], or null.
 * Definite lengths only (DER), bounded by the buffer.
 */
function der_read(string $buf, int $off): ?array {
    $n = strlen($buf);
    if ($off + 2 > $n) return null;
    $tag = ord($buf[$off]);
    $len = ord($buf[$off + 1]);
    $p = $off + 2;
    if ($len & 0x80) {
        $cnt = $len & 0x7f;
        if ($cnt < 1 || $cnt > 4 || $p + $cnt > $n) return null;
        if (ord($buf[$p]) === 0) return null;                 // DER: no leading zero length octet
        $len = 0;
        for ($i = 0; $i < $cnt; $i++) $len = ($len << 8) | ord($buf[$p + $i]);
        if ($len < 0x80) return null;                         // DER: short form was required
        $p += $cnt;
    }
    if ($p + $len > $n) return null;
    return [$tag, substr($buf, $p, $len), $p + $len];
}

/** RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER } -> modulus bits, or null. */
function der_rsa_public_key(string $der): ?int {
    $seq = der_read($der, 0);
    if ($seq === null || $seq[0] !== 0x30 || $seq[2] !== strlen($der)) return null;
    $nEl = der_read($seq[1], 0);
    if ($nEl === null || $nEl[0] !== 0x02) return null;
    $eEl = der_read($seq[1], $nEl[2]);
    if ($eEl === null || $eEl[0] !== 0x02 || $eEl[2] !== strlen($seq[1])) return null;
    foreach ([$nEl[1], $eEl[1]] as $int) {
        if ($int === '' || ord($int[0]) & 0x80) return null;                       // empty or negative
        if (strlen($int) > 1 && $int[0] === "\0" && !(ord($int[1]) & 0x80)) return null; // DER: minimal INTEGER
    }
    $mod = ltrim($nEl[1], "\0");
    $exp = ltrim($eEl[1], "\0");
    if ($mod === '' || $exp === '') return null;                                   // zero
    if (!(ord(substr($mod, -1)) & 1) || !(ord(substr($exp, -1)) & 1)) return null;   // n and e are odd
    // RFC 8017 §3.1: e is an integer between 3 and n - 1 (e odd, n odd: e < n suffices)
    if (strlen($exp) === 1 && ord($exp) < 3) return null;
    if (strlen($exp) > strlen($mod) || (strlen($exp) === strlen($mod) && strcmp($exp, $mod) >= 0)) return null;
    return (strlen($mod) - 1) * 8 + strlen(decbin(ord($mod[0])));
}

/**
 * Real size in bits of an RSA public key (p= value), with a pure-PHP DER
 * parser (no OpenSSL needed, same result on every server). Supported
 * formats, each verified explicitly:
 *   1. SubjectPublicKeyInfo with the rsaEncryption OID (the usual DKIM format)
 *   2. PKCS#1 RSAPublicKey
 * @return int|false  modulus bits, or false when p= is no readable RSA key
 */
function dkim_rsa_bits(string $p) {
    $der = base64_decode($p, true);
    if ($der === false || $der === '') return false;
    $spki = der_read($der, 0);
    if ($spki !== null && $spki[0] === 0x30 && $spki[2] === strlen($der)) {
        $algo = der_read($spki[1], 0);
        // RFC 3279 §2.3.1: AlgorithmIdentifier = rsaEncryption OID + parameters that MUST be NULL
        if ($algo !== null && $algo[0] === 0x30 && $algo[1] === "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00") {
            $oid  = der_read($algo[1], 0);
            $bits = der_read($spki[1], $algo[2]);
            if ($oid !== null && $oid[0] === 0x06 && $oid[1] === "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
                && $bits !== null && $bits[0] === 0x03 && $bits[2] === strlen($spki[1])
                && $bits[1] !== '' && $bits[1][0] === "\0") {
                $r = der_rsa_public_key(substr($bits[1], 1));
                if ($r !== null) return $r;
            }
        }
    }
    $r = der_rsa_public_key($der);   // PKCS#1
    return $r !== null ? $r : false;
}

/** One selector lookup: CNAME on the name itself + TXT values (direct or via CNAME). */
function dkim_lookup(string $resolver, string $name): array {
    $q = dig_query($resolver, 'TXT', $name);
    $nameLc = strtolower($name);
    $cname = [];
    $txt = [];
    foreach ($q['records'] as $r) {
        if ($r['type'] === 'CNAME' && $r['owner'] === $nameLc) $cname[] = $r['rdata'];
        elseif ($r['type'] === 'TXT') $txt[] = txt_value($r['rdata']);
    }
    return ['ok' => $q['ok'], 'error' => $q['error'], 'cname' => $cname, 'txt' => $txt];
}

/**
 * @param list<array{s:string,d:string}> $targets  selector/domain pairs to query
 * @param array<string,bool> $usedByEml  "selector|domain" (lowercase) of the signatures of the uploaded message
 */
function analyze_dkim(string $resolver, array $targets, array $usedByEml): array {
    $found = [];
    $issues = [];
    $errors = 0;
    $lookupErrors = [];
    $done = 0;
    $wildcard = []; // domain => fingerprint of the wildcard answer, or null

    foreach ($targets as $tg) {
        $s = $tg['s'];
        $d = $tg['d'];
        if (budget_left() <= 0) break;
        $done++;

        // Wildcard probe (once per domain): a random selector that cannot exist.
        // If it answers, identical answers for real selectors are not keys.
        if (!array_key_exists($d, $wildcard)) {
            $wildcard[$d] = null;
            $probe = dkim_lookup($resolver, 'zz-probe-'.bin2hex(random_bytes(5)).'._domainkey.'.$d);
            if ($probe['ok'] && ($probe['cname'] || $probe['txt'])) {
                // CNAME targets of a wildcard are identical for every name, TXT too
                $wildcard[$d] = json_encode([$probe['cname'], $probe['txt']]);
                $issues[] = ['level' => 'info', 'msg' => t('dkim_wildcard', $d)];
            }
        }

        $name = $s.'._domainkey.'.$d;
        $lk = dkim_lookup($resolver, $name);
        if (!$lk['ok']) {
            // kept per selector: "no key" and "DNS error" are different results
            $errors++;
            $lookupErrors[] = ['selector' => $s, 'domain' => $d, 'error' => dns_reason($lk['error'])];
            continue;
        }
        if (!$lk['txt'] && !$lk['cname']) continue;
        if ($wildcard[$d] !== null && json_encode([$lk['cname'], $lk['txt']]) === $wildcard[$d]) continue;

        $tags = null;
        foreach ($lk['txt'] as $r) {
            $tags = parse_dkim_record($r);
            if ($tags !== null) break;
        }
        // TXT that is not a DKIM key and no CNAME delegation: not a selector
        if ($tags === null && !$lk['cname']) continue;

        $entry = [
            'selector' => $s,
            'domain'   => $d,
            'name'     => $name,
            'cname'    => $lk['cname'],
            'txt'      => $lk['txt'],
            'state'    => 'no_key',   // active | testing | revoked | invalid | no_key
            'issues'   => [],
        ];

        if ($tags !== null) {
            $entry['tags'] = $tags;
            unset($entry['tags']['_invalid']);
            $ktype = strtolower($tags['k'] ?? 'rsa');
            $entry['key_type'] = $ktype;

            $used = isset($usedByEml[strtolower($s).'|'.$d]);
            if (isset($tags['_invalid'])) {
                // malformed record: ignored by verifiers, never a usable key
                $entry['state'] = 'invalid';
                $entry['issues'][] = ['level'=>$used ? 'critical' : 'warning','msg'=>t('dkim_record_invalid', $tags['_invalid'])];
                if ($used) $entry['issues'][] = ['level'=>'critical','msg'=>t('dkim_invalid_used')];
                unset($entry['tags']['_invalid']);
                $found[] = $entry;
                continue;
            }
            if ($tags['p'] === '') {
                // RFC 6376 §3.6.1: an empty p= means the key has been revoked
                $entry['state'] = 'revoked';
                $used = isset($usedByEml[strtolower($s).'|'.$d]);
                $entry['issues'][] = $used
                    ? ['level'=>'critical','msg'=>t('dkim_revoked_used')]
                    : ['level'=>'info','msg'=>t('dkim_revoked')];
            } else {
                $raw  = base64_decode($tags['p'], true);
                // a key that cannot be used is never "active": it is excluded from
                // active_count and from the verdict on the uploaded message
                $invalid = null;
                if ($raw === false) {
                    $invalid = t('dkim_bad_key');
                } elseif ($ktype === 'ed25519' && strlen($raw) !== 32) {
                    // RFC 8463 §4: the Ed25519 public key is exactly 32 bytes
                    $invalid = t('dkim_ed25519_len', strlen($raw));
                } elseif ($ktype !== 'ed25519') {
                    $bits = dkim_rsa_bits($tags['p']);
                    if ($bits === false) {
                        // not a readable RSA key in any supported format
                        $invalid = t('dkim_rsa_unreadable');
                    } elseif ($bits < 1024) {
                        // RFC 8301 §3.2: verifiers must not accept signatures with RSA < 1024 bit
                        $invalid = t('dkim_rsa_short', $bits);
                    }
                }
                if ($invalid !== null) {
                    $entry['state'] = 'invalid';
                    // critical when the uploaded message is signed with it, warning otherwise
                    $entry['issues'][] = ['level'=>$used ? 'critical' : 'warning','msg'=>$invalid];
                    if ($used) $entry['issues'][] = ['level'=>'critical','msg'=>t('dkim_invalid_used')];
                    $found[] = $entry;
                    continue;
                }
                $entry['state'] = 'active';
                if (isset($tags['t']) && strpos($tags['t'], 'y') !== false) {
                    $entry['state'] = 'testing';
                    $entry['issues'][] = ['level'=>'warning','msg'=>t('dkim_testing')];
                }
                if ($ktype === 'ed25519') {
                    // valid 32-byte key: the RSA size checks do not apply
                    $entry['key_bits'] = 256;
                } else {
                    // readable RSA key of at least 1024 bits (checked above)
                    $entry['key_bits'] = $bits;
                    if ($bits < 2048) $entry['issues'][] = ['level'=>'info','msg'=>t('dkim_1024', $bits)];
                }
            }
        } else {
            // CNAME without a key at the target (e.g. inactive Microsoft 365 selector)
            $entry['issues'][] = ['level'=>'info','msg'=>t('dkim_cname_no_key')];
        }
        $found[] = $entry;
    }

    $skipped = count($targets) - $done;
    if ($skipped > 0) $issues[] = ['level'=>'warning','msg'=>t('dkim_truncated', $skipped)];
    if ($errors > 0)  $issues[] = ['level'=>'warning','msg'=>t('dkim_dns_errors', $errors)];

    $active = 0; $revoked = 0; $invalid = 0;
    $all = $issues;
    foreach ($found as $f) {
        if ($f['state'] === 'active' || $f['state'] === 'testing') $active++;
        if ($f['state'] === 'revoked') $revoked++;
        if ($f['state'] === 'invalid') $invalid++;
        foreach ($f['issues'] as $i) $all[] = $i;
    }
    if (count($found) > 0 && $active === 0) {
        $issues[] = $all[] = ['level'=>'warning','msg'=>t('dkim_no_active')];
    }

    // critical: a revoked key is still used to sign; warning: nothing found,
    // no active key, weak/testing keys or incomplete scan; unknown: no answer at all
    $status = worst_status($all);
    if (count($found) === 0 && $status === 'ok') $status = 'warning';
    if ($done > 0 && $errors === $done)          $status = 'unknown';

    return [
        'tried'         => count($targets),
        'found'         => $found,
        'count'         => count($found),
        'active_count'  => $active,
        'revoked_count' => $revoked,
        'invalid_count' => $invalid,
        'errors'        => $errors,
        'lookup_errors' => $lookupErrors,   // [{selector, domain, error}] DNS failures per selector
        'truncated'     => $skipped > 0,
        'issues'        => $issues,
        'status'        => $status,
    ];
}

/**
 * OVHcloud hint: OVHcloud selectors embed the service ID (ovhmo/ovhemp/ovhex<ID>-selectorN)
 * and cannot be in the default list. When the domain's mail is on OVHcloud (MX on
 * *.mail.ovh.net / *.mail.ovh.ca, or SPF include of mx.ovh.com / mx.ovh.ca) and no
 * OVHcloud selector was found, explain how to check them.
 */
function ovh_dkim_hint(array $mx, array $spf, array $dkim): ?array {
    $onOvh = false;
    foreach ($mx['records'] ?? [] as $r) {
        if (preg_match('/\.mail\.ovh\.(net|ca)\.?$/i', (string)$r['host'])) { $onOvh = true; break; }
    }
    foreach ($spf['includes'] ?? [] as $inc) {
        if (preg_match('/^mx\.ovh\.(com|ca)\.?$/i', (string)$inc)) { $onOvh = true; break; }
    }
    if (!$onOvh) return null;
    foreach ($dkim['found'] ?? [] as $f) {
        if (preg_match('/^ovh(mo|emp|ex)\d+-selector\d$/i', (string)$f['selector'])) return null;
    }
    return ['level' => 'info', 'msg' => t('dkim_ovh_hint')];
}

// ---------- MX ----------
function analyze_mx(string $resolver, string $domain): array {
    $q = dig_query($resolver, 'MX', $domain);
    if (!$q['ok']) {
        return ['records' => [], 'issues' => [dns_fail_issue($domain, $q)], 'status' => 'unknown'];
    }
    $mx = [];
    foreach ($q['records'] as $r) {
        if ($r['type'] === 'MX' && preg_match('/^(\d+)\s+(.+?)\.?$/', $r['rdata'], $m)) {
            $mx[] = ['priority'=>(int)$m[1], 'host'=>$m[2]];
        }
    }
    usort($mx, function ($a, $b) { return $a['priority'] <=> $b['priority']; });

    // Null MX (RFC 7505 §3): a single MX with preference 0 and target "."
    $nullCount = 0; $rootOther = [];
    foreach ($mx as $r) {
        if ($r['host'] !== '.' && $r['host'] !== '') continue;
        if ($r['priority'] === 0) $nullCount++; else $rootOther[] = $r['priority'];
    }
    $isNull = count($mx) === 1 && $nullCount === 1;

    $issues = [];
    $status = 'ok';
    foreach ($rootOther as $pref) {
        $issues[] = ['level'=>'warning','msg'=>t('mx_root_target', $pref)];
        $status = 'warning';
    }
    if (count($mx) === 0) {
        // RFC 5321 §5.1: without MX, the A/AAAA of the domain is an implicit MX
        // one address is enough for an implicit MX; "no address" needs both
        // answers to be conclusive, otherwise the result is undetermined
        $hasAddr = false; $failed = [];
        foreach (['A', 'AAAA'] as $type) {
            $qa = dig_query($resolver, $type, $domain);
            if (!$qa['ok']) { $failed[] = [$type, $qa]; continue; }
            foreach ($qa['records'] as $ra) if ($ra['type'] === $type) $hasAddr = true;
        }
        if ($hasAddr) {
            $issues[] = ['level'=>'warning','msg'=>t('mx_implicit')];
            $status = 'warning';
        } elseif ($failed) {
            foreach ($failed as [$type, $qa]) $issues[] = dns_fail_issue($domain.' ('.$type.')', $qa);
            $status = 'unknown';
        } else {
            $issues[] = ['level'=>'critical','msg'=>t('mx_none')];
            $status = 'critical';
        }
    } elseif ($isNull) {
        $issues[] = ['level'=>'info','msg'=>t('mx_null')];
    } elseif ($nullCount > 0) {
        $issues[] = ['level'=>'warning','msg'=>t('mx_null_mixed')];
        $status = 'warning';
    } elseif (count($mx) === 1 && !$rootOther) {
        $issues[] = ['level'=>'info','msg'=>t('mx_single')];
    }
    return [
        'records' => $mx,
        'null_mx' => $isNull,
        'issues'  => $issues,
        'status'  => $status,
    ];
}

// ---------- EML ----------
/**
 * Extracts the signatures of an EML.
 * - Only DKIM-Signature is a DKIM signature of the sender: the key lives at
 *   <s>._domainkey.<d>, so s= is always read together with its own d=.
 * - ARC-Message-Signature / ARC-Seal are added by intermediate servers
 *   (gateways, anti-spam filters): selector and domain are NOT the sender's,
 *   they are only reported as information and never queried.
 *
 * @return array{dkim: list<array{s:string,d:string}>, arc: list<array{s:string,d:string}>}
 */
function extract_signatures_from_eml(string $content): array {
    $out = ['dkim' => [], 'arc' => []];
    // header block only (up to the first empty line), with RFC 5322 unfolding
    $parts   = preg_split('/\r?\n\r?\n/', $content, 2);
    $headers = (string)preg_replace('/\r?\n[ \t]+/', ' ', $parts[0] ?? '');
    if (!preg_match_all('/^(DKIM-Signature|ARC-Message-Signature):(.*)$/mi', $headers, $m, PREG_SET_ORDER)) {
        return $out;
    }
    $seen = [];
    foreach ($m as $h) {
        $kind = strcasecmp($h[1], 'DKIM-Signature') === 0 ? 'dkim' : 'arc';
        $tags = [];
        foreach (explode(';', $h[2]) as $kv) {
            $kv = trim($kv);
            if ($kv === '' || strpos($kv, '=') === false) continue;
            [$k, $v] = array_map('trim', explode('=', $kv, 2));
            $tags[strtolower($k)] = (string)preg_replace('/\s+/', '', $v);
        }
        $sel = $tags['s'] ?? '';
        $dom = strtolower(rtrim($tags['d'] ?? '', '.'));
        if (!is_valid_selector($sel) || !is_valid_domain($dom)) continue;
        $key = $kind.'|'.strtolower($sel).'|'.$dom;
        if (isset($seen[$key])) continue;
        $seen[$key] = true;
        $out[$kind][] = ['s' => $sel, 'd' => $dom];
    }
    return $out;
}

/**
 * DMARC identifier alignment between the DKIM d= domain and the From domain
 * (RFC 9989 §3.2.10):
 *   exact   -> identical domains (passes with adkim=s and adkim=r)
 *   relaxed -> same Organizational Domain, found with the DNS Tree Walk
 *              (passes only with adkim=r)
 *   none     -> different Organizational Domains
 *   no_dmarc -> the From domain has no DMARC record in its tree: alignment
 *               cannot be evaluated (receivers apply no DMARC check at all),
 *               reported as neutral instead of "not aligned"
 *   unknown  -> a temporary DNS error prevented the check
 */
function dkim_alignment(string $resolver, string $d, string $from): string {
    $d = strtolower($d); $from = strtolower($from);
    if ($d === $from) return 'exact';
    $wf = dmarc_tree_walk($resolver, $from);
    if ($wf['error'] !== null) return 'unknown';
    if (!$wf['records']) return 'no_dmarc';
    $od = dmarc_org_domain($resolver, $d);
    $of = dmarc_org_domain($resolver, $from);
    if ($od === null || $of === null) return 'unknown';
    return $od === $of ? 'relaxed' : 'none';
}

/**
 * Domains of the addresses in the From and To/Cc headers.
 * Used to tell whether the message is internal (same domain): Microsoft 365
 * and other providers do not DKIM-sign mail that stays inside the tenant.
 *
 * @return array{from: list<string>, rcpt: list<string>}
 */
/**
 * Mailboxes of an address header value (RFC 5322 §3.4).
 * - display names (quoted strings) and comments are removed first, so an
 *   address written inside them is never taken for the real one;
 * - the list is split into mailboxes at top-level "," and ";", group names
 *   ("Team:") are dropped, and the choice between name-addr (<...>) and
 *   addr-spec is made for EACH mailbox;
 * - unclosed quotes, comments or angle brackets, or a mailbox without a
 *   valid domain, make the value malformed (its domains are then unreliable).
 * Linear scan; values over 262144 chars are reported as malformed.
 *
 * @return array{domains: list<string>, malformed: bool}
 */
function header_address_domains(string $value): array {
    $bad = ['domains' => [], 'malformed' => true];
    if (strlen($value) > 262144) return $bad;
    $clean = ''; $inQuote = false; $depth = 0; $len = strlen($value);
    for ($i = 0; $i < $len; $i++) {
        $c = $value[$i];
        if (($inQuote || $depth > 0) && $c === '\\') { $i++; continue; }   // quoted-pair
        if ($depth === 0 && $c === '"') { $inQuote = !$inQuote; continue; }
        if ($inQuote) continue;
        if ($c === '(') { $depth++; continue; }
        if ($c === ')' && $depth > 0) { $depth--; continue; }
        if ($depth > 0) continue;
        $clean .= $c;
    }
    if ($inQuote || $depth > 0) return $bad;                    // unclosed quote / comment
    // split into mailboxes at top-level separators (outside <...>)
    $tokens = []; $cur = ''; $angle = 0;
    for ($i = 0, $n = strlen($clean); $i < $n; $i++) {
        $c = $clean[$i];
        if ($c === '<') $angle++;
        elseif ($c === '>') { if ($angle === 0) return $bad; $angle--; }
        if ($angle === 0 && ($c === ',' || $c === ';')) { $tokens[] = $cur; $cur = ''; continue; }
        $cur .= $c;
    }
    if ($angle !== 0) return $bad;                              // unclosed <
    $tokens[] = $cur;
    $out = []; $malformed = false;
    foreach ($tokens as $tok) {
        $tok = trim($tok);
        if (preg_match('/^[^<>@]*:/', $tok, $m)) $tok = trim(substr($tok, strlen($m[0])));   // group name
        if ($tok === '') continue;
        if (preg_match('/<([^<>]*)>/', $tok, $m)) $tok = $m[1];  // name-addr -> angle-addr
        $at = strrpos($tok, '@');
        $d  = $at === false ? '' : strtolower(rtrim(trim(substr($tok, $at + 1)), '.'));
        if (!is_valid_domain($d)) { $malformed = true; continue; }
        if (!in_array($d, $out, true)) $out[] = $d;
    }
    return ['domains' => $out, 'malformed' => $malformed];
}

/**
 * Address domains of the message and the state of its From (Author Domain):
 *   ok        -> exactly one From header, readable, one domain
 *   absent    -> no From header
 *   repeated  -> more than one From header
 *   malformed -> unreadable From (unclosed quote/comment/<, no valid mailbox)
 *   multiple  -> several mailboxes with different domains
 * RFC 9989 §4.4: with a malformed, absent or repeated From the Author Domain
 * cannot be determined, so the verdict on the message is undetermined.
 */
function eml_address_domains(string $content): array {
    $parts   = preg_split('/\r?\n\r?\n/', $content, 2);
    $headers = (string)preg_replace('/\r?\n[ \t]+/', ' ', $parts[0] ?? '');
    $lines = function (string $name) use ($headers): array {
        return preg_match_all('/^'.$name.':(.*)$/mi', $headers, $m) ? $m[1] : [];
    };
    $domainsOf = function (string $name) use ($lines): array {
        $out = [];
        foreach ($lines($name) as $line) foreach (header_address_domains($line)['domains'] as $d) $out[] = $d;
        return $out;
    };
    $fromLines = $lines('From');
    $status = 'ok';
    if (!$fromLines) {
        $status = 'absent';
    } elseif (count($fromLines) > 1) {
        $status = 'repeated';
    } else {
        $f = header_address_domains($fromLines[0]);
        if ($f['malformed'] || !$f['domains']) $status = 'malformed';
        elseif (count($f['domains']) > 1)      $status = 'multiple';
    }
    return [
        'from'        => array_values(array_unique($domainsOf('From'))),
        'from_status' => $status,
        'rcpt'        => array_values(array_unique(array_merge($domainsOf('To'), $domainsOf('Cc')))),
    ];
}

/** Internal = a single sender domain and every To/Cc recipient in that same domain. */
function eml_is_internal(array $addr): bool {
    if (($addr['from_status'] ?? 'ok') !== 'ok' || count($addr['from']) !== 1 || !$addr['rcpt']) return false;
    foreach ($addr['rcpt'] as $d) if ($d !== $addr['from'][0]) return false;
    return true;
}

/**
 * Whether $domain exists, from an answer for it. NXDOMAIN with a CNAME owned by
 * $domain in the answer refers to the end of the chain (RFC 6604 §2): the
 * alias itself exists (RFC 8020 §2 applies to the name that does not exist).
 * null when the query failed: the existence is unknown.
 */
function domain_exists(array $q, string $domain): ?bool {
    if (!$q['ok']) return null;                        // DNS error: existence unknown
    if ($q['status'] !== 'NXDOMAIN') return true;
    foreach ($q['records'] as $r) {
        if ($r['type'] === 'CNAME' && $r['owner'] === strtolower(rtrim($domain, '.'))) return true;
    }
    return false;
}

// ---------- INPUT ----------
$LANG = pick_lang($_POST['lang'] ?? ($_GET['lang'] ?? null));

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
if ($method !== 'POST') bail(405, t('err_only_post'));

$contentType = (string)($_SERVER['CONTENT_TYPE'] ?? '');
$domain     = '';
$selectors  = [];
$resolver   = DEFAULT_RESOLVER;
$emlContent = '';

/** Returns $v only when it is a string (JSON input can hold any type). */
$str = function ($v, string $default = ''): string {
    return is_string($v) ? trim($v) : $default;
};

if (stripos($contentType, 'application/json') !== false) {
    $raw  = file_get_contents('php://input') ?: '';
    $data = json_decode($raw, true);
    if (!is_array($data)) bail(400, t('err_bad_json'));
    $LANG     = pick_lang($data['lang'] ?? ($_GET['lang'] ?? null));
    $domain   = strtolower($str($data['domain'] ?? ''));
    $resolver = $str($data['resolver'] ?? '', DEFAULT_RESOLVER) ?: DEFAULT_RESOLVER;
    if (isset($data['selectors']) && is_array($data['selectors'])) {
        foreach ($data['selectors'] as $s) if (is_string($s)) $selectors[] = trim($s);
    }
    if (isset($data['eml_b64']) && is_string($data['eml_b64']) && $data['eml_b64'] !== '') {
        // base64 grows the payload by 4/3
        if (strlen($data['eml_b64']) > (int)ceil(MAX_EML_BYTES * 4 / 3) + 4) bail(413, t('err_eml_big'));
        $dec = base64_decode($data['eml_b64'], true);
        if ($dec === false || $dec === '') bail(400, t('err_eml_b64'));
        $emlContent = $dec;
    }
} else {
    // A body larger than post_max_size reaches PHP with empty $_POST/$_FILES
    if (!$_POST && !$_FILES && (int)($_SERVER['CONTENT_LENGTH'] ?? 0) > 0) bail(413, t('err_post_big'));
    $domain   = strtolower($str($_POST['domain'] ?? ''));
    $resolver = $str($_POST['resolver'] ?? '', DEFAULT_RESOLVER) ?: DEFAULT_RESOLVER;
    $selRaw   = $str($_POST['selectors'] ?? '');
    if ($selRaw !== '') {
        $selectors = array_values(array_filter(array_map('trim', preg_split('/[\s,]+/', $selRaw) ?: [])));
    }
    if (isset($_FILES['eml']) && is_array($_FILES['eml']) && !is_array($_FILES['eml']['error'] ?? null)) {
        $err = (int)($_FILES['eml']['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($err === UPLOAD_ERR_INI_SIZE || $err === UPLOAD_ERR_FORM_SIZE) bail(413, t('err_upload', $err));
        if ($err !== UPLOAD_ERR_OK && $err !== UPLOAD_ERR_NO_FILE)          bail(400, t('err_upload', $err));
        if ($err === UPLOAD_ERR_OK && is_uploaded_file((string)$_FILES['eml']['tmp_name'])) {
            if ((int)($_FILES['eml']['size'] ?? 0) > MAX_EML_BYTES) bail(413, t('err_eml_big'));
            $emlContent = file_get_contents((string)$_FILES['eml']['tmp_name']) ?: '';
        }
    }
}

if ($domain === '' || !is_valid_domain($domain)) bail(400, t('err_domain'));
if (!is_valid_resolver($resolver))               bail(400, t('err_resolver'));

// ---------- DoS GUARDS ----------
// Per-IP limit first (so one client cannot fill every global slot), then the
// global one. Busy -> HTTP 429 + Retry-After: the web UI waits and retries by
// itself (client-side queue), so no PHP worker is held while waiting.
$bucket  = client_bucket();
$IP_SLOT = $bucket === null ? true : acquire_slot('ip'.$bucket, MAX_PER_IP);
if ($IP_SLOT === null) {
    header('Retry-After: '.RETRY_AFTER);
    bail(429, t('err_busy_ip'), ['retry_after' => RETRY_AFTER, 'scope' => 'ip']);
}
$SLOT = acquire_slot('slot', MAX_CONCURRENT);
if ($SLOT === null) {
    header('Retry-After: '.RETRY_AFTER);
    bail(429, t('err_busy'), ['retry_after' => RETRY_AFTER, 'scope' => 'global']);
}

// Probe: one cheap query tells right away whether dig works and whether the
// resolver answers, instead of burning the whole time budget on timeouts.
$T_START = microtime(true);
$probe = dig_query($resolver, 'SOA', $domain);
if (!$probe['ok']) {
    if ($probe['error'] === 'exec')    bail(500, t('err_dig'));
    if ($probe['error'] === 'timeout') bail(502, t('err_resolver_down', $resolver));
    bail(502, t('err_resolver_status', $resolver, $probe['error']));
}
$DNS_ERRORS = [];

// ---------- EML ----------
$emlTargets = [];   // signatures aligned with the analysed domain: their keys are looked up
$usedByEml  = [];
$emlInfo    = null;
$author = null;   // Author Domain of the uploaded message (RFC5322.From)
if ($emlContent !== '') {
    $sigs = extract_signatures_from_eml($emlContent);
    $addr = eml_address_domains($emlContent);
    // DMARC judges the RFC5322.From domain: the verdict on the message uses it
    // even when the user typed another domain (the DNS checks of the typed
    // domain stay separate). A malformed, absent or repeated From leaves the
    // Author Domain undetermined (RFC 9989 §4.4): no fallback to the typed domain.
    if ($addr['from_status'] === 'ok') $author = $addr['from'][0];
    $dkimSigs = [];
    foreach ($sigs['dkim'] as $sg) {
        // no_author: the From is not usable, alignment cannot be evaluated (not a DNS error)
        $sg['alignment'] = $author !== null ? dkim_alignment($resolver, $sg['d'], $author) : 'no_author';
        $dkimSigs[] = $sg;
        if ($sg['alignment'] !== 'none') {
            $emlTargets[] = ['s' => $sg['s'], 'd' => $sg['d']];
            $usedByEml[strtolower($sg['s']).'|'.$sg['d']] = true;
        }
    }
    $emlInfo = [
        'author_domain'   => $author,              // RFC5322.From domain judged by DMARC, null if undetermined
        'author_status'   => $addr['from_status'], // ok | absent | repeated | malformed | multiple
        'author_differs'  => $author !== null && $author !== $domain,  // From is not the analysed domain
        'dkim_signed'     => count($dkimSigs) > 0,
        'internal'        => eml_is_internal($addr), // sender and recipients in the same domain
        'from_domains'    => $addr['from'],
        'rcpt_domains'    => $addr['rcpt'],
        'dkim_signatures' => $dkimSigs,       // every DKIM-Signature, with its alignment
        'arc_signatures'  => $sigs['arc'],    // ignored for DKIM verification
    ];
}

// Selectors: custom ones and those of the EML signatures are MERGED (so the
// key that actually signed the message is always checked); the default list
// is used only when neither is available.
$selectors = array_values(array_filter(array_map('normalize_selector', $selectors), 'is_valid_selector'));
$targets = [];
$seenT = [];
$addTarget = function (string $s, string $d) use (&$targets, &$seenT): void {
    $k = strtolower($s).'|'.$d;
    if (isset($seenT[$k])) return;
    $seenT[$k] = true;
    $targets[] = ['s' => $s, 'd' => $d];
};
// Keys of EML signatures of ANOTHER domain (e.g. a Gmail message while the
// analysed domain is the company's) are looked up separately (dkim_eml): they
// serve the verdict on the message and never enter the DKIM section of the
// analysed domain, which keeps its own selectors (default list included).
// A signature belongs to the analysed domain when it is aligned with it
// (same domain, parent/child, or same Organizational Domain, RFC 9989).
$related = function (string $d) use ($domain, $author, $resolver): bool {
    if ($author === $domain) return true;   // targets are already aligned with the From
    if ($d === $domain || ends_with($d, '.'.$domain) || ends_with($domain, '.'.$d)) return true;
    return in_array(dkim_alignment($resolver, $d, $domain), ['exact', 'relaxed'], true);
};
$emlOther = [];
foreach ($emlTargets as $tg) {
    if ($related($tg['d'])) $addTarget($tg['s'], $tg['d']);
    else $emlOther[] = $tg;
}
foreach ($selectors as $s)   $addTarget($s, $domain);
$hasOwn = false;
foreach ($targets as $tg) if ($tg['d'] === $domain) $hasOwn = true;
if (!$hasOwn && !$selectors) {
    foreach (DEFAULT_SELECTORS as $s) $addTarget($s, $domain);
}
$omitted = max(0, count($targets) - MAX_SELECTORS);
if ($omitted > 0) $targets = array_slice($targets, 0, MAX_SELECTORS);

// ---------- RUN ----------
$t0 = $T_START;   // from the first DNS query: EML alignment lookups included
$out = [
    'domain'                  => $domain,
    'resolver'                => $resolver,
    'lang'                    => $LANG,
    'timestamp'               => gmdate('c'),
    'eml_selectors_extracted' => array_values(array_unique(array_column($emlTargets, 's'))),
    'eml'                     => $emlInfo,
    'selectors_used'          => array_values(array_unique(array_column($targets, 's'))),
    'mx'    => analyze_mx($resolver, $domain),
    'spf'   => analyze_spf($resolver, $domain),
    'dmarc' => analyze_dmarc($resolver, $domain, domain_exists($probe, $domain)),
    'dkim'  => analyze_dkim($resolver, $targets, $usedByEml),
    // keys of EML signatures of other domains: used only by the message verdict
    'dkim_eml' => $emlOther ? analyze_dkim($resolver, $emlOther, $usedByEml) : null,
];
if ($omitted > 0) {
    $out['dkim']['truncated'] = true;
    $out['dkim']['selectors_omitted'] = $omitted;
    $out['dkim']['issues'][] = ['level' => 'warning', 'msg' => t('dkim_selectors_omitted', $omitted, MAX_SELECTORS)];
    if ($out['dkim']['status'] === 'ok') $out['dkim']['status'] = 'warning';
} else {
    $out['dkim']['selectors_omitted'] = 0;
}
if ($emlInfo !== null && $author === null) {
    $out['eml']['author_dmarc'] = null;   // Author Domain undetermined: no policy to look up
} elseif ($emlInfo !== null) {
    // DMARC policy of the Author Domain: the one the verdict on the message uses
    $ad = $author === $domain
        ? $out['dmarc']
        : analyze_dmarc($resolver, $author, domain_exists(dig_query($resolver, 'SOA', $author), $author));
    $out['eml']['author_dmarc'] = [
        'policy_domain'    => $ad['policy_domain'] ?? null,
        'policy_tag'       => $ad['policy_tag'] ?? null,
        'policy'           => $ad['policy'] ?? null,
        'policy_effective' => $ad['policy_effective'] ?? null,
        'applied'          => $ad['applied'] ?? null,
        'test_mode'        => $ad['test_mode'] ?? false,
        'adkim'            => strtolower($ad['tags']['adkim'] ?? 'r'),
        'status'           => $ad['status'] ?? 'unknown',   // unknown: DNS error, policy not verifiable
        'undetermined'     => !empty($ad['undetermined']),   // sp/np undetermined (existence unknown)
    ];
}
if ($hint = ovh_dkim_hint($out['mx'], $out['spf'], $out['dkim'])) {
    $out['dkim']['issues'][] = $hint;
}
$out['dns_errors'] = count($DNS_ERRORS);
$out['elapsed_ms'] = (int)round((microtime(true)-$t0)*1000);

// overall: critical > warning > unknown > ok
$rank = ['ok' => 0, 'unknown' => 1, 'warning' => 2, 'critical' => 3];
$worst = 'ok';
foreach (['mx','spf','dmarc','dkim'] as $k) {
    $s = $out[$k]['status'] ?? 'ok';
    if (($rank[$s] ?? 0) > $rank[$worst]) $worst = $s;
}
$out['overall_status'] = $worst;

// DNS data may contain octets that are not UTF-8 (TXT is binary, RFC 1035
// §3.3.14): they become U+FFFD instead of making json_encode() fail.
$json = json_encode($out, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE);
if ($json === false) bail(500, 'JSON encoding failed: '.json_last_error_msg());
echo $json;
