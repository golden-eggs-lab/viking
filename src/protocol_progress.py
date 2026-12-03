

import os
from threading import Event, Thread
import time


class ProtocolProgress:
    def __init__(self, comm, logger):
        self.comm = comm
        self.logger = logger
        self.interval = max(0, float(os.environ.get("FEDTOPK_PROGRESS_INTERVAL_SECONDS", "30")))
        self.started = time.monotonic()
        self.stop_event = Event()
        self.thread = None

    def emit(self):
        now = time.monotonic()
        last_message = getattr(self.comm, "_last_message_at", self.started)
        self.logger.info(
            '[PROGRESS] role=%s mode=%s round=%s/%s completed=%s elapsed_s=%.1f '
            'last_message=%s message_idle_s=%.1f',
            self.comm.roleNumber, self.comm.verticalMode,
            self.comm.get_protocol_round() + 1,
            getattr(self.comm, "noPruneRounds", "unknown"),
            getattr(self.comm, "_progress_rounds_completed", 0), now - self.started,
            getattr(self.comm, "_last_message_code", "none"), max(0, now - last_message),
        )
        if self.comm.verticalMode == "VariantI2":
            inputs = getattr(self.comm, "i2_round_inputs", None)
            if inputs is not None and inputs["round"] == self.comm.get_protocol_round():
                expected = set(range(self.comm.numberParties))
                self.logger.info('[I2_INPUT_WAIT] round=%s missing_TA=%s missing_SG=%s dispatched=%s',
                                 inputs["round"], sorted(expected - set(inputs["TA"])),
                                 sorted(expected - set(inputs["SG"])), inputs["dispatched"])

    def start(self):
        if self.interval <= 0:
            return

        def report():
            while not self.stop_event.wait(self.interval):
                self.emit()

        self.thread = Thread(target=report, name="ProtocolProgress", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread is not None:
            self.thread.join(timeout=1)
