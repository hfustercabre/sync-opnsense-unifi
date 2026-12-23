<?php

/*
 * unifi-opnsense-sync: OPNsense's cron runs the sync every 10 minutes through
 * the configd action in actions_unifisync.conf. Put here by install.sh; to stop
 * it, remove this file and run "configctl cron restart".
 */

function unifisync_cron()
{
    return [['autocron' => ['/usr/local/sbin/configctl -d unifisync run', '*/10']]];
}
