"""
TrustFlow Attack Surface Management — Scheduler

Monitors active ASM schedules in the database and automatically triggers
scans when they become due based on their configured frequency (daily, weekly, monthly).
"""

import time
import logging
from datetime import datetime
from src.database import db, AsmSchedule
from src.attack_surface.orchestrator import trigger_scan

logger = logging.getLogger("trustflow.asm.scheduler")

def check_and_trigger_schedules():
    """
    Queries active ASM schedules, calculates if a run is due based on the
    frequency (daily, weekly, monthly), and triggers scans for any due targets.
    """
    logger.info("Checking scheduled attack surface scans...")
    session = db.Session()
    try:
        now = datetime.utcnow()
        # Fetch active schedules
        active_schedules = session.query(AsmSchedule).filter(AsmSchedule.active == True).all()
        logger.info(f"Found {len(active_schedules)} active schedules.")
        
        for sched in active_schedules:
            is_due = False
            last_run = sched.last_run
            
            if last_run is None:
                # Never run before, trigger immediately
                is_due = True
            else:
                elapsed_seconds = (now - last_run).total_seconds()
                freq_lower = sched.frequency.strip().lower() if sched.frequency else "weekly"
                
                if freq_lower == "daily":
                    # 24 hours
                    if elapsed_seconds >= 86400:
                        is_due = True
                elif freq_lower == "weekly":
                    # 7 days
                    if elapsed_seconds >= 604800:
                        is_due = True
                elif freq_lower == "monthly":
                    # 30 days
                    if elapsed_seconds >= 2592000:
                        is_due = True
                else:
                    # Default weekly if unrecognized frequency
                    if elapsed_seconds >= 604800:
                        is_due = True
                        
            if is_due:
                logger.info(f"Schedule ID {sched.id} is due for {sched.target_domain}. Triggering scan...")
                try:
                    # Trigger the scan in background thread
                    scan_id = trigger_scan(target_domain=sched.target_domain, tenant_id=sched.tenant_id)
                    logger.info(f"Successfully triggered scan ID {scan_id} for target {sched.target_domain}")
                    
                    # Update last_run time
                    sched.last_run = now
                    session.commit()
                except Exception as trigger_err:
                    logger.error(f"Failed to trigger scan for schedule ID {sched.id}: {trigger_err}")
                    session.rollback()
                    
    except Exception as e:
        logger.error(f"Error checking active schedules: {e}", exc_info=True)
    finally:
        session.close()

def run_scheduler_loop(interval_seconds: int = 60):
    """
    Starts an infinite monitoring loop that runs the scheduler check at
    the specified interval.
    """
    logger.info(f"Starting ASM Scheduler daemon. Check interval: {interval_seconds}s")
    while True:
        try:
            check_and_trigger_schedules()
        except Exception as err:
            logger.error(f"Scheduler daemon loop encountered an error: {err}")
        time.sleep(interval_seconds)

if __name__ == "__main__":
    # Configure logging if run directly
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
    )
    # Start loop (checks every 60s)
    run_scheduler_loop(60)
