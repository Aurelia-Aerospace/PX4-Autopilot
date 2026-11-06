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

#include <gtest/gtest.h>
#include <string.h>
#include "rid_auth.hpp"

using V = RidAuth::Verdict;

static constexpr uint8_t MODULE = 125;
static constexpr uint8_t SPOOFER = 50;

class RidAuthTest : public ::testing::Test
{
protected:
	void SetUp() override
	{
		memset(_seed, 0x42, sizeof(_seed));
		crypto_sign_public_key(_pk, _seed);
		memset(auth.nonce, 0x17, sizeof(auth.nonce));
	}

	// what the RID firmware does (aurelia_ArduremoteID DroneCAN.cpp, AUTH_CHALLENGE)
	void module_signs(uint8_t sig[64]) { crypto_sign(sig, _seed, nullptr, auth.nonce, sizeof(auth.nonce)); }

	bool authenticate(uint8_t node, uint64_t now)
	{
		uint8_t sig[64];
		module_signs(sig);
		return auth.on_auth_response(node, sig, sizeof(sig), _pk, now);
	}

	RidAuth auth;
	uint8_t _seed[32];
	uint8_t _pk[32];
};

TEST_F(RidAuthTest, unauthenticatedArmStatusIsChallengedNotPublished)
{
	EXPECT_EQ(auth.on_arm_status(MODULE, 1000), V::Challenge);
}

TEST_F(RidAuthTest, nonceSignedByModuleKeyAuthenticates)
{
	EXPECT_TRUE(authenticate(MODULE, 1000));
	EXPECT_EQ(auth.on_arm_status(MODULE, 1500), V::Publish);
}

TEST_F(RidAuthTest, wrongKeyIsRejected)
{
	uint8_t sig[64];
	module_signs(sig);
	uint8_t other_pk[32];
	uint8_t other_seed[32];
	memset(other_seed, 0x99, sizeof(other_seed));
	crypto_sign_public_key(other_pk, other_seed);

	EXPECT_FALSE(auth.on_auth_response(MODULE, sig, sizeof(sig), other_pk, 1000));
	EXPECT_EQ(auth.on_arm_status(MODULE, 1500), V::Challenge);
}

TEST_F(RidAuthTest, signatureOverAnotherNonceIsRejected)
{
	uint8_t sig[64];
	module_signs(sig);
	auth.nonce[0] ^= 1;
	EXPECT_FALSE(auth.on_auth_response(MODULE, sig, sizeof(sig), _pk, 1000));
}

TEST_F(RidAuthTest, shortSignatureIsRejected)
{
	uint8_t sig[64];
	module_signs(sig);
	EXPECT_FALSE(auth.on_auth_response(MODULE, sig, 63, _pk, 1000));
}

TEST_F(RidAuthTest, otherNodeIsIgnoredWhileModuleIsAuthenticated)
{
	ASSERT_TRUE(authenticate(MODULE, 1000));
	EXPECT_EQ(auth.on_arm_status(SPOOFER, 1500), V::Ignore);
	EXPECT_EQ(auth.on_arm_status(MODULE, 1600), V::Publish);
}

TEST_F(RidAuthTest, silenceLongerThanDeauthTimeoutChallengesAgain)
{
	ASSERT_TRUE(authenticate(MODULE, 1000));
	EXPECT_EQ(auth.on_arm_status(MODULE, 1000 + RidAuth::DEAUTH_US), V::Publish);
	EXPECT_EQ(auth.on_arm_status(MODULE, 1000 + 2 * RidAuth::DEAUTH_US + 1), V::Challenge);
}

TEST_F(RidAuthTest, otherNodeOnlyKeepsModuleAliveIfItIsTheModule)
{
	// a spoofer talking must not refresh the module's timer
	ASSERT_TRUE(authenticate(MODULE, 1000));
	EXPECT_EQ(auth.on_arm_status(SPOOFER, 1000 + RidAuth::DEAUTH_US), V::Ignore);
	EXPECT_EQ(auth.on_arm_status(SPOOFER, 1000 + RidAuth::DEAUTH_US + 1), V::Challenge);
}
