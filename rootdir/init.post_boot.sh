#!/system/vendor/bin/sh
#
# Script to setup many things after boot

echo 3000000 > /proc/sys/kernel/sched_min_granularity_ns

echo 1 > /proc/sys/kernel/sched_bore
echo 1 > /proc/sys/kernel/sched_burst_fork_atavistic
echo 19 > /proc/sys/kernel/sched_burst_penalty_offset
echo 2048 > /proc/sys/kernel/sched_burst_penalty_scale

echo 100 > /dev/blkio/background/blkio.weight

echo $(pidof system_server) > /dev/cpuctl/top-app/tasks
echo 5120 > /dev/cpuctl/foreground/cpu.shares

echo NO_TTWU_QUEUE > /d/sched_features
echo NO_RT_RUNTIME_SHARE > /d/sched_features
echo NO_GENTLE_FAIR_SLEEPERS > /d/sched_features
echo NO_START_DEBIT > /d/sched_features

echo 110 > /proc/sys/vm/watermark_scale_factor

# Some apps may crash due to SIGBUS on misaligned access
echo 2 > /proc/cpu/alignment

/vendor/bin/timekeep restore
