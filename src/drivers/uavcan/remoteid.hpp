/****************************************************************************
 *
 *   Copyright (C) 2024 PX4 Development Team. All rights reserved.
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

#include <lib/systemlib/mavlink_log.h>
#include <uORB/Subscription.hpp>
#include <uORB/Publication.hpp>
#include <uORB/topics/sensor_gps.h>
#include <uORB/topics/vehicle_status.h>
#include <uORB/topics/vehicle_land_detected.h>
#include <uORB/topics/vehicle_air_data.h>
#include <uORB/topics/vehicle_local_position.h>
#include <uORB/topics/home_position.h>
#include <uORB/topics/open_drone_id_basic_id.h>
#include <uORB/topics/open_drone_id_operator_id.h>
#include <uORB/topics/open_drone_id_arm_status.h>
#include <uORB/topics/open_drone_id_self_id.h>
#include <uORB/topics/open_drone_id_system.h>
#include <uORB/topics/secure_command_request.h>
#include <uORB/topics/secure_command_reply.h>

#include <uavcan/uavcan.hpp>
#include <dronecan/remoteid/BasicID.hpp>
#include <dronecan/remoteid/Location.hpp>
#include <dronecan/remoteid/SelfID.hpp>
#include <dronecan/remoteid/System.hpp>
#include <dronecan/remoteid/ArmStatus.hpp>
#include <dronecan/remoteid/OperatorID.hpp>
#include <dronecan/remoteid/SecureCommand.hpp>

#include <px4_platform_common/module_params.h>

#ifdef PX4_CRYPTO
#include <lib/crypto/rid_auth.hpp>
#endif

class UavcanRemoteIDController : public ModuleParams
{
public:
	UavcanRemoteIDController(uavcan::INode &node);
	~UavcanRemoteIDController() = default;

	int init();

private:
	typedef uavcan::MethodBinder<UavcanRemoteIDController *, void (UavcanRemoteIDController::*)(const uavcan::TimerEvent &)>
	TimerCbBinder;

	typedef uavcan::MethodBinder<UavcanRemoteIDController *, void (UavcanRemoteIDController::*)(const uavcan::TimerEvent &)>
	OtaTimerCbBinder;

	static constexpr unsigned MAX_RATE_HZ = 1;
	uavcan::TimerEventForwarder<TimerCbBinder>    _timer;
	uavcan::TimerEventForwarder<OtaTimerCbBinder> _ota_poll_timer;

	void periodic_update(const uavcan::TimerEvent &);
	void ota_poll(const uavcan::TimerEvent &);

	void send_basic_id();
	void send_location();
	void send_self_id();
	void send_system();
	void send_operator_id();

	void arm_status_sub_cb(const uavcan::ReceivedDataStructure<dronecan::remoteid::ArmStatus> &msg);

	void secure_command_server_cb(
		const uavcan::ReceivedDataStructure<dronecan::remoteid::SecureCommand::Request> &req,
		dronecan::remoteid::SecureCommand::Response &rsp);

	void secure_command_client_cb(
		const uavcan::ServiceCallResult<dronecan::remoteid::SecureCommand> &result);

	uavcan::INode &_node;

	uORB::Subscription _vehicle_gps_position_sub{ORB_ID(vehicle_gps_position)};
	uORB::SubscriptionData<vehicle_status_s> _vehicle_status{ORB_ID(vehicle_status)};
	uORB::Subscription _vehicle_land_detected_sub{ORB_ID(vehicle_land_detected)};
	uORB::Subscription _vehicle_air_data_sub{ORB_ID(vehicle_air_data)};
	uORB::Subscription _vehicle_local_position_sub{ORB_ID(vehicle_local_position)};
	uORB::Subscription _home_position_sub{ORB_ID(home_position)};
	uORB::Subscription _open_drone_id_basic_id{ORB_ID(open_drone_id_basic_id)};
	uORB::Subscription _open_drone_id_operator_id{ORB_ID(open_drone_id_operator_id)};
	uORB::Subscription _open_drone_id_self_id{ORB_ID(open_drone_id_self_id)};
	uORB::Subscription _open_drone_id_system{ORB_ID(open_drone_id_system)};
	uORB::Publication<open_drone_id_arm_status_s> _open_drone_id_arm_status_pub{ORB_ID(open_drone_id_arm_status)};

	uavcan::Publisher<dronecan::remoteid::BasicID> _uavcan_pub_remoteid_basicid;
	uavcan::Publisher<dronecan::remoteid::Location> _uavcan_pub_remoteid_location;
	uavcan::Publisher<dronecan::remoteid::SelfID> _uavcan_pub_remoteid_self_id;
	uavcan::Publisher<dronecan::remoteid::System> _uavcan_pub_remoteid_system;
	uavcan::Publisher<dronecan::remoteid::OperatorID> _uavcan_pub_remoteid_operator_id;

	using ArmStatusBinder = uavcan::MethodBinder < UavcanRemoteIDController *,
	      void (UavcanRemoteIDController::*)(const uavcan::ReceivedDataStructure<dronecan::remoteid::ArmStatus> &) >;

	uavcan::Subscriber<dronecan::remoteid::ArmStatus, ArmStatusBinder> _uavcan_sub_arm_status;

	using SecureCommandBinder = uavcan::MethodBinder<UavcanRemoteIDController *,
	      void (UavcanRemoteIDController::*)(
		      const uavcan::ReceivedDataStructure<dronecan::remoteid::SecureCommand::Request> &,
		      dronecan::remoteid::SecureCommand::Response &)>;

	uavcan::ServiceServer<dronecan::remoteid::SecureCommand, SecureCommandBinder> _uavcan_secure_command_server;

	using SecureCommandClientBinder = uavcan::MethodBinder<UavcanRemoteIDController *,
	      void (UavcanRemoteIDController::*)(
		      const uavcan::ServiceCallResult<dronecan::remoteid::SecureCommand> &)>;

	uavcan::ServiceClient<dronecan::remoteid::SecureCommand, SecureCommandClientBinder> _uavcan_secure_command_client;

	uORB::Publication<secure_command_reply_s>  _secure_command_reply_pub{ORB_ID(secure_command_reply)};
	uORB::Subscription                         _secure_command_request_sub{ORB_ID(secure_command_request)};

	dronecan::remoteid::System _takeoff_system_msg{};
	bool _takeoff_location_set{false};

	uint8_t  _rid_node_id{0};      // learned from first aurelia Status message
	bool     _rid_sk_pending{false};
	uint32_t _rid_sk_pending_seq{0};

	int _ota_fd{-1}; // open file descriptor during OTA_CHUNK transfer
	orb_advert_t _mavlink_log_pub{nullptr};

#ifdef PX4_CRYPTO
	void handle_secure_command_local(const secure_command_request_s &req);

	void send_auth_challenge(uint8_t node_id);
	void auth_client_cb(const uavcan::ServiceCallResult<dronecan::remoteid::SecureCommand> &result);

	// own client: auth must not share the relay/OTA client and its pending-state flags
	uavcan::ServiceClient<dronecan::remoteid::SecureCommand, SecureCommandClientBinder> _uavcan_auth_client;
	RidAuth  _rid_auth{};
	uint64_t _auth_failed_text_us{0};

	uint8_t _session_key[32]{};
	bool    _session_valid{false};
	bool    _ota_active{false};
	bool    _ota_begin_pending{false};  // waiting for ESP32 OTA_BEGIN (erase) response
	uint32_t _ota_begin_seq{0};         // sequence of the pending OTA_BEGIN request
	uint32_t _session_epoch{0};         // incremented on each GET_SESSION_KEY
	uint32_t _ota_begin_epoch{0};       // epoch at OTA_BEGIN dispatch; stale if != _session_epoch

	// OTA pipeline (ArduPilot-style): ota_poll owns all state transitions
	struct OtaChunk { uint8_t data[220]; uint8_t length; uint32_t sequence; bool is_last; bool valid; };
	OtaChunk _ota_inflight{};        // chunk currently in-flight over DroneCAN (kept for retry)
	OtaChunk _ota_buf{};             // one-deep buffer: next chunk queued while in-flight
	bool _dronecan_pending{false};
	bool _dronecan_is_last_chunk{false};
	bool _ota_dronecan_done{false};  // set by callback, cleared by ota_poll
	bool _ota_dronecan_success{false};
#endif
};
