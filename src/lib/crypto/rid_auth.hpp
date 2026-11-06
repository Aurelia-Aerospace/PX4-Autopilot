/****************************************************************************
 *
 *   Copyright (c) 2026 PX4 Development Team. All rights reserved.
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

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <monocypher.h>

// Remote ID module authentication, ported from ArduPilot AP_OpenDroneID (set_arm_status / set_auth_response):
// ArmStatus counts only from the node that signed our last nonce, and only while that node keeps talking.
class RidAuth
{
public:
	enum class Verdict { Publish, Challenge, Ignore };

	static constexpr uint64_t DEAUTH_US = 1050000; // module sends ArmStatus at 2 Hz

	uint8_t nonce[32] {};

	Verdict on_arm_status(uint8_t node_id, uint64_t now_us)
	{
		// ponytail: de-auth is checked on the next ArmStatus instead of a timer, nothing reads the state in between
		if (_authenticated && now_us - _last_status_us > DEAUTH_US) {
			_authenticated = false;
		}

		if (!_authenticated) {
			return Verdict::Challenge;
		}

		if (node_id != _node_id) {
			return Verdict::Ignore;
		}

		_last_status_us = now_us;
		return Verdict::Publish;
	}

	// The module answers with monocypher crypto_sign (EdDSA over BLAKE2b), so crypto_check, not crypto_ed25519_check.
	bool on_auth_response(uint8_t node_id, const uint8_t *sig, size_t sig_len, const uint8_t public_key[32],
			      uint64_t now_us)
	{
		if (sig_len < 64 || crypto_check(sig, public_key, nonce, sizeof(nonce)) != 0) {
			return false;
		}

		_authenticated = true;
		_node_id = node_id;
		_last_status_us = now_us; // else the next ArmStatus could find it already stale
		return true;
	}

private:
	bool _authenticated{false};
	uint8_t _node_id{0};
	uint64_t _last_status_us{0};
};
