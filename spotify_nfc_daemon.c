#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "nfc_lib.h"
#include <curl/curl.h>
#include <signal.h>
#include <time.h>
#include <syslog.h>
#include <ctype.h>

// Konfiguration
#define MOPIDY_URL "http://localhost:6680/mopidy/rpc"
#define PAUSE_DELAY 2
#define LOG_IDENT "spotify-nfc"

// Globale Statusvariablen
char current_tag_uid[32] = "";
time_t tag_removed_time = 0;
int is_playing = 0;
int keep_running = 1;

void handle_sigint(int sig) {
    (void)sig;
    syslog(LOG_INFO, "Daemon wird beendet...");
    keep_running = 0;
}

static size_t discard_cb(void *ptr, size_t size, size_t nmemb, void *userdata) {
    (void)ptr; (void)userdata;
    return size * nmemb;
}

// Mopidy API Kommunikation
void mopidy_rpc(const char* method, const char* params_json) {
    CURL *curl = curl_easy_init();
    if(curl) {
        char json_data[512];
        if (params_json)
            snprintf(json_data, sizeof(json_data), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\",\"params\":%s}", method, params_json);
        else
            snprintf(json_data, sizeof(json_data), "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"%s\"}", method);

        struct curl_slist *headers = curl_slist_append(NULL, "Content-Type: application/json");
        curl_easy_setopt(curl, CURLOPT_URL, MOPIDY_URL);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_data);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 2L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard_cb); /* avoid printing body to stdout */
        curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 1L);   
        CURLcode res =curl_easy_perform(curl);
        if (res != CURLE_OK) {
            syslog(LOG_ERR, "Mopidy RPC failed: %s", curl_easy_strerror(res));
        }
        curl_easy_cleanup(curl);
    }
}

// Konvertiert Spotify Web-URL zu Mopidy-URI
void convert_to_uri(const char *url, char *dest) {
    const char *types[] = {"/track/", "/playlist/", "/album/"};
    const char *names[] = {"track", "playlist", "album"};
    for (int i = 0; i < 3; i++) {
        char *start = strstr(url, types[i]);
        if (start) {
            start += strlen(types[i]);
            sprintf(dest, "spotify:%s:", names[i]);
            char *end = strpbrk(start, " \r\n\xFE?");
            if (end) strncat(dest, start, end - start);
            else strcat(dest, start);
            return;
        }
    }
    dest[0] = '\0';
}

void read_tag_url(nfc_device *pnd, nfc_target *nt, char *url_out) {
    (void)pnd; (void)nt;
    unsigned char *buf = NULL;
    size_t buflen = 0;
    char *uid_hex = NULL;
    int is_type2 = -1;

    /* Read tag image using the library (opens device itself). */
    int r = nfc_read_tag_image(&buf, &buflen, &uid_hex, &is_type2);
    if (r != NFC_OK) {
        syslog(LOG_WARNING, "nfc_read_tag_image failed: %s (%d)", nfc_status_str(r), r);
        url_out[0] = '\0';
        return;
    }

    /* Parse the dump for an NDEF URI */
    char *uri = NULL;
    int pres = nfc_parse_dump_for_uri(buf, buflen, is_type2, &uri);
    if (pres != NFC_OK) {
        syslog(LOG_WARNING, "nfc_parse_dump_for_uri failed: %s (%d)", nfc_status_str(pres), pres);
        url_out[0] = '\0';
        free(buf); free(uid_hex);
        return;
    }

    strncpy(url_out, uri, 127);
    url_out[127] = '\0';
    free(uri);
    free(buf);
    free(uid_hex);
}

void process_tag(nfc_device *pnd, nfc_target *nt) {
    char uid[32] = "";
    for (size_t i = 0; i < nt->nti.nai.szUidLen; i++) 
        sprintf(uid + strlen(uid), "%02x", nt->nti.nai.abtUid[i]);

    // Nur loggen, wenn ein neuer Tag erkannt wird oder die Wiedergabe pausiert war
    if (strcmp(uid, current_tag_uid) != 0) {
        char url[128] = "", uri[128] = "";
        read_tag_url(pnd, nt, url);
        convert_to_uri(url, uri);

        if (uri[0] != '\0') {
            syslog(LOG_INFO, "Tag erkannt: UID=%s, Spotify-URL=%s", uid, url);
            syslog(LOG_DEBUG, "Konvertierte URI: %s", uri);

            strcpy(current_tag_uid, uid);

            // Mopidy Befehlskette
            mopidy_rpc("core.tracklist.clear", NULL);
            char params[256];
            snprintf(params, sizeof(params), "{\"uris\": [\"%s\"]}", uri);
            mopidy_rpc("core.tracklist.add", params);
            mopidy_rpc("core.playback.play", NULL);

            syslog(LOG_INFO, "Wiedergabe für %s gestartet.", uri);
            is_playing = 1;
        } else {
            syslog(LOG_WARNING, "Tag erkannt (UID=%s), aber keine Spotify-URL gefunden.", uid);
        }
    } else if (!is_playing) {
        syslog(LOG_INFO, "Bekannter Tag (UID=%s) wieder aufgelegt. Fortsetzen.", uid);
        mopidy_rpc("core.playback.resume", NULL);
        is_playing = 1;
    }
    tag_removed_time = 0;
}

int main() {
    openlog(LOG_IDENT, LOG_PID, LOG_DAEMON);
    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);

    nfc_context *context;
    nfc_init(&context);
    nfc_device *pnd = nfc_open(context, NULL);
    if (!pnd) {
        syslog(LOG_ERR, "PN532 konnte nicht geöffnet werden.");
        return 1;
    }
    nfc_initiator_init(pnd);
    nfc_modulation nm = {.nmt = NMT_ISO14443A, .nbr = NBR_106};

    syslog(LOG_INFO, "NFC Spotify Daemon aktiv.");

    while (keep_running) {
        nfc_target nt;
        if (nfc_initiator_select_passive_target(pnd, nm, NULL, 0, &nt) > 0) {
            process_tag(pnd, &nt);
        } else {
            if (is_playing && tag_removed_time == 0) tag_removed_time = time(NULL);
            if (is_playing && difftime(time(NULL), tag_removed_time) >= PAUSE_DELAY) {
                syslog(LOG_INFO, "Tag zu lange entfernt. Pause.");
                mopidy_rpc("core.playback.pause", NULL);
                is_playing = 0;
            }
        }
        // sleep(1);
    }

    nfc_close(pnd);
    nfc_exit(context);
    closelog();
    return 0;
}

