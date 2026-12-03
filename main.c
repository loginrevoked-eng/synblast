#include "synblast/packet/config.h"
#include "synblast/picker/bucket/deser.h"
#include "synblast/picker/json/json.h"
#include "synblast/picker/json/value.h"
#include "synblast/pump/stats.h"
#include "synblast/logging/logging.h"
#include "synblast/pump/ctx.h"
#include <minwindef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>


static syn_scan_ctx_t *g_ctx = NULL;

static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type)
{
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT) {
        if (g_ctx) {
            syn_scan_trigger_quit(g_ctx, SYN_SCAN_QUIT_CTRL_C, "Ctrl+C pressed by user.");
        }
        return TRUE;
    }
    return FALSE;
}

char *scanner_ext_dump_picker_state(picker_t *picker)
{
    uint32_t cap = 4096;
    for (;;) {
        char *out = (char *)malloc(cap);
        if (out == NULL)
            return NULL;
        if (picker_dump_state(picker, out, cap) == PICKER_OK)
            return out;

        picker_error_t error = picker_get_error(picker);
        free(out);
        if (error != PICKER_ERROR_BUFFER_TOO_SMALL || cap > UINT32_MAX / 2)
            return NULL;
        cap *= 2;
    }
}

int scanner_ext_write_text(const char *path, const char *data, size_t len)
{
    if (!data || !path) {
        return 0;
    }

    FILE *fp = fopen(path, "wb");
    if (!fp) {
        return 0;
    }

    size_t written = (len > 0) ? fwrite(data, 1, len, fp) : 0;
    fclose(fp);

    return written == len;
}

void summarize(syn_scan_ctx_t *ctx, const char *dump_file)
{
    info("Scan complete: %u open ports, %u alive responses.", ctx->open.len, ctx->alive.len);
    char *rendered = scanner_ext_render_open_ports(ctx);
    if (rendered)
    {
        if (rendered[0] != '\0')
        {
            info_m(1, "\n%s", rendered);
            if (dump_file != NULL)
            {
                scanner_ext_write_text(dump_file, rendered, strlen(rendered));
            }
        }
        free(rendered);
    }

    char *summary = syn_stats_summary_prose_new(ctx);
    if (summary)
    {
        if (summary[0] != '\0')
        {
            info_m(1, "\n%s", summary);
        }
        free(summary);
    }
}

void persist(syn_scan_ctx_t *ctx, const char *resume_file)
{
    if (!resume_file || ctx->quit.reason == SYN_SCAN_QUIT_TX_FINISHED)
    {
        return;
    }
    char *resume_json = scanner_ext_dump_picker_state(&ctx->picker);
    if (resume_json != NULL)
        scanner_ext_write_text(resume_file, resume_json, strlen(resume_json));
    free(resume_json);
}

int finish(syn_scan_ctx_t *ctx, const char *resume_file, const char *dump_file)
{
    g_ctx = NULL;
    summarize(ctx, dump_file);
    persist(ctx, resume_file);
    syn_scan_ctx_clear(ctx);
    return 0;
}

static int start(syn_scan_ctx_t *ctx, DWORD wait)
{
    char ctx_info[2048];
    if (syn_ctx_sprintf(ctx, ctx_info, sizeof(ctx_info)) >= 0)
        info_m(1, "Scan configuration:\n%s", ctx_info);

    g_ctx = ctx;
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    info("Scanner running. Press Ctrl+C to abort...");
    return syn_scan_wait(ctx, SYN_SCAN_WAIT_ALL, INFINITE, INFINITE, INFINITE, wait);
}

int run_with_ctx(syn_scan_ctx_t *ctx, DWORD wait, const char *resume_file, const char *dump_file)
{
    int s_rc = start(ctx, wait);
    int f_rc = finish(ctx, resume_file, dump_file);
    return s_rc != 0 ? s_rc : f_rc;
}


typedef struct {
    const char *cidr;
    const char *ports;
    uint16_t src_port;
    const char *key;
    uint32_t rate_kpps;
    uint32_t tick_ms;
    DWORD wait_ms;
    enum log_level log_level;
    const char *resume_file;
    const char *dump_file;
    int exclude_private_ranges;
} cli_args_t;

struct version_t {
    int major;
    int minor;
    int patch;
};

static void parse_cli_args(const char *prog, struct version_t ver, int argc, char **argv, cli_args_t *out)
{
    *out = (cli_args_t){
        .cidr                   = NULL,
        .ports                  = "443",
        .src_port               = 8080,
        .key                    = "yomomma-needs-a-big-boy",
        .rate_kpps              = 100,
        .tick_ms                = 30,
        .wait_ms                = 5000,
        .log_level              = LOG_MANDATORY_INFO,
        .resume_file            = "resume.json",
        .dump_file              = NULL,
        .exclude_private_ranges = 0,
    };

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0 ||
            strcmp(argv[i], "-?") == 0 || strcmp(argv[i], "--man") == 0) {
            info_m(1, "Usage: %s -x <cidr> [-g ports] [-B src_port] [-Z key] [-q rate_kpps] [-J tick_ms] [-M wait_ms] [-ll level] [-f resume_file] [-odu dump_file] [--epr] [-v]", prog);
            exit(0);
        } else if (strcmp(argv[i], "-v") == 0 || strcmp(argv[i], "--version") == 0) {
            info_m(1, "%s v%d.%d.%d", prog, ver.major, ver.minor, ver.patch);
            exit(0);
        } else if (strcmp(argv[i], "-x") == 0 && i + 1 < argc) { /* eXternal network block (CIDR) */
            out->cidr = argv[++i];
        } else if (strcmp(argv[i], "-g") == 0 && i + 1 < argc) { /* Gateways / ports */
            out->ports = argv[++i];
        } else if (strcmp(argv[i], "-B") == 0 && i + 1 < argc) { /* Bind ephemeral source port */
            out->src_port = (uint16_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-Z") == 0 && i + 1 < argc) { /* Z-entropy crypto seed */
            out->key = argv[++i];
        } else if (strcmp(argv[i], "-q") == 0 && i + 1 < argc) { /* Quantum packet velocity (kpps) */
            out->rate_kpps = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-J") == 0 && i + 1 < argc) { /* Jitter / clock quantum (ms) */
            out->tick_ms = (uint32_t)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-M") == 0 && i + 1 < argc) { /* Moratorium / drain cooldown (ms) */
            out->wait_ms = (DWORD)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-ll") == 0 && i + 1 < argc) { /* Log level */
            out->log_level = (enum log_level)strtoul(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "-f") == 0 && i + 1 < argc) { /* Resume file */
            out->resume_file = argv[++i];
        } else if (strcmp(argv[i], "-odu") == 0 && i + 1 < argc) { /* Output dump file */
            out->dump_file = argv[++i];
        } else if (strcmp(argv[i], "-epr") == 0) { /* Exclude private ranges */
            out->exclude_private_ranges = 1;
        }  else if (strcmp(argv[i], "-hv") == 0) {
            info_m(1,
                "--hv (help-verbose):\n"
                "synblast - stateless asynchronous TCP SYN port scanner\n\n"
                "Usage:\n"
                "  synblast -x <cidr> [options]\n\n"
                "Target & Scan Options:\n"
                "  -x <cidr>        Target IPv4 network range in CIDR notation (required, e.g. 10.4.81.0/24).\n"
                "  -g <ports>       Target TCP port list or range (default: 443, e.g. 22,80,443 or 1-1024).\n"
                "  -B <src_port>    Source TCP port used for outgoing SYN probes (default: 8080).\n"
                "  -Z <key>         Secret key for stateless SYN-cookie sequence validation (default: built-in).\n"
                "  --epr            Exclude RFC1918/private and reserved IPv4 address ranges.\n\n"
                "Rate Limiting & Timing:\n"
                "  -q <rate_kpps>   Maximum transmit rate in thousands of packets per second (default: 100).\n"
                "  -J <tick_ms>     Token-bucket refill timer interval in milliseconds (default: 30).\n"
                "  -M <wait_ms>     Post-transmit drain timeout in milliseconds for late replies (default: 5000).\n\n"
                "Output & State:\n"
                "  -ll <level>      Logging verbosity threshold as an integer (default: mandatory info).\n"
                "  -f <file>        Checkpoint file path for saving scan state on abort (default: resume.json).\n"
                "  -odu <file>      Output file path to write discovered open ports.\n"
                "  -v               Print version information and exit.\n"
            );
            exit(0);
        } else {
            info_m(1, "%s: illegal option -- %s (try -h)", prog, argv[i]);
            exit(1);
        }
    }

    if (!out->cidr) {
        info_m(1, "%s: missing mandatory -x <cidr> specification (try -h)", prog);
        exit(1);
    }
}

int main(int argc, char **argv)
{
    logger_init(LOG_MANDATORY_INFO);

    cli_args_t args;
    struct version_t synblast_version = { 0, 1, 0 };
    parse_cli_args("synblast", synblast_version, argc, argv, &args);

    logger_init(args.log_level);
    info_m(1, "Initializing synblast...");

    uint32_t picker_flags = args.exclude_private_ranges ? PICKER_EXCLUDE_PRIVATE_RANGES : PICKER_FLAG_NONE;

    syn_scan_ctx_t ctx;
    if (syn_scan_init_ctx_flat(&ctx, args.cidr, args.ports, picker_flags, args.src_port, (const uint8_t *)args.key, strlen(args.key), args.rate_kpps, args.tick_ms, NULL, NULL))
    {
        info_m(1, "Failed to initialize scanner context.");
        return 1;
    }

    return run_with_ctx(&ctx, args.wait_ms, args.resume_file, args.dump_file);
}
