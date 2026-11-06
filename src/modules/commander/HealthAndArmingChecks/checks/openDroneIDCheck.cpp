/****************************************************************************
 *
 *   Copyright (c) 2023 PX4 Development Team. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 * 3. Neither the name PX4 nor the names of its contributors may be
 *    used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
 * OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED
 * AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 ****************************************************************************/

#include "openDroneIDCheck.hpp"
#include <drivers/drv_hrt.h>

using namespace time_literals;

void OpenDroneIDChecks::checkAndReport(const Context &context, Report &reporter)
{
	reporter.failsafeFlags().remote_id_unhealthy =
		!context.status().open_drone_id_system_present ||
		!context.status().open_drone_id_system_healthy;

	if (!_param_com_arm_odid.get()) {
		return;
	}

	const bool is_error = _param_com_arm_odid.get() >= 2;
	const NavModes affected_modes = is_error ? NavModes::All : NavModes::None;
	const events::Log log_level = is_error ? events::Log::Error : events::Log::Warning;

	if (!context.status().open_drone_id_system_present) {
		/* EVENT
		 * @description
		 * Open Drone ID system failed to report. Make sure it is setup and installed properly.
		 *
		 * <profile name="dev">
		 * This check can be configured via <param>COM_ARM_ODID</param> parameter.
		 * </profile>
		 */
		reporter.healthFailure(affected_modes, health_component_t::open_drone_id,
				       events::ID("check_open_drone_id_missing"),
				       log_level, "Open Drone ID system missing");

		if (reporter.mavlink_log_pub()) {
			mavlink_log_critical(reporter.mavlink_log_pub(), "Preflight Fail: Open Drone ID system missing");
		}

	} else if (!context.status().open_drone_id_system_healthy) {
		/* EVENT
		 * @description
		 * Open Drone ID system reported being unhealthy.
		 *
		 * <profile name="dev">
		 * This check can be configured via <param>COM_ARM_ODID</param> parameter.
		 * </profile>
		 */
		reporter.healthFailure(affected_modes, health_component_t::open_drone_id,
				       events::ID("check_open_drone_id_unhealthy"),
				       log_level, "Open Drone ID system not ready");

		if (reporter.mavlink_log_pub()) {
			mavlink_log_critical(reporter.mavlink_log_pub(), "Preflight Fail: Open Drone ID system not ready");
		}
	}

	// In-flight: check ODID module flying_allowed status, debounced like ArduCopter:
	// 3 consecutive distinct (by timestamp) fresh ArmStatus messages with status 3
	open_drone_id_arm_status_s arm_status{};

	if (_param_com_odid_fs_act.get() > 0
	    && _open_drone_id_arm_status_sub.copy(&arm_status)
	    && hrt_elapsed_time(&arm_status.timestamp) < 5_s) {
		if (arm_status.timestamp != _arm_status_last_timestamp) {
			_arm_status_last_timestamp = arm_status.timestamp;
			const bool not_allowed = arm_status.status == open_drone_id_arm_status_s::ODID_ARM_STATUS_FAIL_FLYING_NOT_ALLOWED;
			_flying_not_allowed_count = not_allowed ? (_flying_not_allowed_count < 3 ? _flying_not_allowed_count + 1 : 3) : 0;
		}

	} else {
		_flying_not_allowed_count = 0;
	}

	const bool flying_not_allowed = _flying_not_allowed_count >= 3;
	reporter.failsafeFlags().odid_flying_not_allowed = flying_not_allowed;

	if (flying_not_allowed && reporter.mavlink_log_pub()) {
		mavlink_log_critical(reporter.mavlink_log_pub(), "ODID: flying not allowed");
	}
}
