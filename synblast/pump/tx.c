#include "tx.h"
#include "stats.h"
#include "../packet/npcap.h"
#include "../packet/pkt.h"
#include "../packet/syn.h"
#include "../throtller/rate.h"
#include "../picker/picker.h"

#include <minwindef.h>
#include <stdint.h>
#include <string.h>

static int open_tx(SynScanCtx *ctx, pcap_t **out_hndl)
{
    pcap_t *hndl = open_pcap(&ctx->route, ctx->cfg.src_port);
    if (!hndl)
    {
        syn_scan_trigger_quit(ctx, SYN_SCAN_QUIT_TX_DIED, "TX thread failed to open pcap handle");
        return 1;
    }

    *out_hndl = hndl;
    return 0;
}

static bool pick_target(SynScanCtx *ctx, scan_target_t *out)
{
    ipv4_t target_ip = 0;
    uint16_t target_port = 0;

    picker_error_t err = picker_pick(&ctx->picker, &target_ip, &target_port);
    if (err != PICKER_OK)
    {
        syn_scan_quit_reason_t reason = err == PICKER_ERROR_EXHAUSTED
            ? SYN_SCAN_QUIT_TX_FINISHED
            : SYN_SCAN_QUIT_PICKER_ERROR_OCCURED;
        syn_scan_trigger_quit(ctx, reason,
            "IP picker error: %s (code=%d)", picker_error_to_string(err), (int)err);
        return false;
    }

    //info("picker draw => %u:%u:%u:%u:%u",
    //    (unsigned)((target_ip >> 24) & 0xFFu),
    //    (unsigned)((target_ip >> 16) & 0xFFu),
    //    (unsigned)((target_ip >> 8) & 0xFFu),
    //    (unsigned)(target_ip & 0xFFu),
    //    (unsigned)target_port);

    memcpy(out->ip, &target_ip, sizeof(target_ip));
    out->port = target_port;
    return true;
}

static int send_probe(SynScanCtx *ctx, pcap_t *hndl, scan_target_t *target)
{
    struct eth_hdr_t pkt;
    syn_init(&pkt, &ctx->cfg, target, 54346);

    if (pcap_send(hndl, &pkt) != PCAP_SEND_OK)
    {
        syn_scan_trigger_quit(ctx, SYN_SCAN_QUIT_TX_DIED, "TX thread failed to send packet");
        return 1;
    }

    return 0;
}

static void record_covered_ip(SynScanCtx *ctx, const scan_target_t *target)
{
    scan_target_t address = *target;
    address.port = 0;
    int newly_covered = 0;
    int failed = 0;

    AcquireSRWLockExclusive(&ctx->lock);
    if (!scan_target_hashset_exists(&ctx->covered, &address)) {
        if (scan_target_hashset_put(&ctx->covered, &address))
            newly_covered = 1;
        else
            failed = 1;
    }
    ReleaseSRWLockExclusive(&ctx->lock);

    if (newly_covered)
        syn_stat_update_field(&ctx->stats, SYN_SCAN_STAT_COVERED, SYN_SCAN_STAT_INCREMENT);
    else if (failed)
        error("failed to record covered IP in the coverage hashset");
}

static int tx_loop(SynScanCtx *ctx, pcap_t *hndl)
{
    while (WaitForSingleObject(ctx->tx_stop, 0) != WAIT_OBJECT_0)
    {
        scan_target_t target;
        if (!pick_target(ctx, &target))
        {
            break;
        }

        scan_target_t picked_target = target;

        if (WaitForSingleObject(ctx->tx_stop, 0) == WAIT_OBJECT_0)
        {
            break;
        }

        if (send_probe(ctx, hndl, &target) != 0)
        {
            return 1;
        }

        syn_stat_update_field(&ctx->stats, SYN_SCAN_STAT_TX, SYN_SCAN_STAT_INCREMENT);
        rate_throttle_wait(&ctx->rate);
        syn_stat_update_field(&ctx->stats, SYN_SCAN_STAT_PKTS, SYN_SCAN_STAT_INCREMENT);
        record_covered_ip(ctx, &picked_target);
    }

    return 0;
}

DWORD WINAPI syn_scan_tx(LPVOID arg)
{
    SynScanCtx *ctx = (SynScanCtx *)arg;

    pcap_t *tx_hndl = NULL;
    if (open_tx(ctx, &tx_hndl) == 0)
    {
        int rc = tx_loop(ctx, tx_hndl);
        pcap_close(tx_hndl);
        return (DWORD)rc;
    }

    return 1;
}
