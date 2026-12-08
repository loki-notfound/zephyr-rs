//! Hard-fork identifiers and activation schedule.
//!
//! Values originate from `../reference/zephyr/src/hardforks/hardforks.cpp` and
//! the `HF_VERSION_*` macros in `cryptonote_config.h`.

use crate::network::Network;

/// Version 3: Djed and pricing records become active.
pub const HF_VERSION_DJED: u8 = 3;
/// Version 4: pricing record update. The oracle still signs `moving_average`
/// at this version; the signed message drops it from version 5 onward.
pub const HF_VERSION_PR_UPDATE: u8 = 4;
/// Version 5: fee and conversion changes.
pub const HF_VERSION_V5: u8 = 5;
/// Version 6: full pricing record including the yield price.
pub const HF_VERSION_V6: u8 = 6;
/// Version 7.
pub const HF_VERSION_V7: u8 = 7;
/// Version 8: audit hard fork.
pub const HF_VERSION_AUDIT: u8 = 8;
/// Version 9: pause hard fork.
pub const HF_VERSION_PAUSE: u8 = 9;
/// Version 10: audit extension hard fork.
pub const HF_VERSION_AUDIT_EXTENSION: u8 = 10;
/// Version 11: current hard fork.
pub const HF_VERSION_V11: u8 = 11;

/// Yield fork height.
pub const YIELD_FORK_HEIGHT: u64 = 360_000;
/// Audit fork height.
pub const AUDIT_FORK_HEIGHT: u64 = 481_500;
/// Version 11 fork height.
pub const HF_VERSION_V11_FORK_HEIGHT: u64 = 536_000;

/// A single hard-fork activation entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardFork {
    /// Hard-fork version.
    pub version: u8,
    /// Activation height. `1` means genesis.
    pub height: u64,
    /// Voting threshold. Zero in the upstream table.
    pub threshold: u8,
    /// Activation timestamp used for time based voting.
    pub time: u64,
}

/// The complete hard-fork schedule for a network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HardForkSchedule {
    /// Activation entries ordered by version.
    pub forks: &'static [HardFork],
    /// Highest height that still uses version 1.
    pub version_1_till: u64,
}

impl HardForkSchedule {
    /// Return the active version at `height`.
    #[must_use]
    pub fn version_for_height(&self, height: u64) -> u8 {
        let mut active = 1;
        for fork in self.forks {
            if fork.height <= height {
                active = fork.version;
            } else {
                break;
            }
        }
        active
    }

    /// Return the activation height for `version`, if scheduled.
    #[must_use]
    pub fn height_for_version(&self, version: u8) -> Option<u64> {
        self.forks
            .iter()
            .find(|fork| fork.version == version)
            .map(|fork| fork.height)
    }
}

/// Mainnet activation table, verbatim from `mainnet_hard_forks`.
pub const MAINNET_HARD_FORKS: [HardFork; 11] = [
    HardFork {
        version: 1,
        height: 1,
        threshold: 0,
        time: 1_685_318_400,
    },
    HardFork {
        version: 2,
        height: 2_000,
        threshold: 0,
        time: 1_685_509_200,
    },
    HardFork {
        version: 3,
        height: 89_300,
        threshold: 0,
        time: 1_696_150_800,
    },
    HardFork {
        version: 4,
        height: 294_000,
        threshold: 0,
        time: 1_720_882_800,
    },
    HardFork {
        version: 5,
        height: 295_000,
        threshold: 0,
        time: 1_721_001_600,
    },
    HardFork {
        version: 6,
        height: 360_000,
        threshold: 0,
        time: 1_728_817_200,
    },
    HardFork {
        version: 7,
        height: 433_000,
        threshold: 0,
        time: 1_737_590_400,
    },
    HardFork {
        version: 8,
        height: 481_500,
        threshold: 0,
        time: 1_743_447_600,
    },
    HardFork {
        version: 9,
        height: 508_000,
        threshold: 0,
        time: 1_746_644_400,
    },
    HardFork {
        version: 10,
        height: 511_000,
        threshold: 0,
        time: 1_746_984_600,
    },
    HardFork {
        version: 11,
        height: 536_000,
        threshold: 0,
        time: 1_749_989_700,
    },
];

/// Testnet activation table, verbatim from `testnet_hard_forks`.
pub const TESTNET_HARD_FORKS: [HardFork; 3] = [
    HardFork {
        version: 1,
        height: 1,
        threshold: 0,
        time: 1_685_318_400,
    },
    HardFork {
        version: 2,
        height: 20,
        threshold: 0,
        time: 1_685_509_200,
    },
    HardFork {
        version: 3,
        height: 100,
        threshold: 0,
        time: 1_688_814_599,
    },
];

/// Stagenet activation table, verbatim from `stagenet_hard_forks`.
pub const STAGENET_HARD_FORKS: [HardFork; 3] = [
    HardFork {
        version: 1,
        height: 1,
        threshold: 0,
        time: 1_685_318_400,
    },
    HardFork {
        version: 2,
        height: 20,
        threshold: 0,
        time: 1_685_509_200,
    },
    HardFork {
        version: 3,
        height: 100,
        threshold: 0,
        time: 1_688_814_599,
    },
];

/// Mainnet schedule.
pub const MAINNET_SCHEDULE: HardForkSchedule = HardForkSchedule {
    forks: &MAINNET_HARD_FORKS,
    version_1_till: 1_999,
};

/// Testnet schedule.
pub const TESTNET_SCHEDULE: HardForkSchedule = HardForkSchedule {
    forks: &TESTNET_HARD_FORKS,
    version_1_till: 19,
};

/// Stagenet schedule.
pub const STAGENET_SCHEDULE: HardForkSchedule = HardForkSchedule {
    forks: &STAGENET_HARD_FORKS,
    version_1_till: 19,
};

/// Fakechain has no static schedule; it is supplied at runtime.
pub const FAKECHAIN_SCHEDULE: HardForkSchedule = HardForkSchedule {
    forks: &[],
    version_1_till: 0,
};

/// Return the static schedule for a network.
#[must_use]
pub const fn schedule(network: Network) -> &'static HardForkSchedule {
    match network {
        Network::Mainnet => &MAINNET_SCHEDULE,
        Network::Testnet => &TESTNET_SCHEDULE,
        Network::Stagenet => &STAGENET_SCHEDULE,
        Network::Fakechain => &FAKECHAIN_SCHEDULE,
    }
}

/// Return the hard-fork version active at `height`.
#[must_use]
pub fn fork_version_for_height(network: Network, height: u64) -> u8 {
    schedule(network).version_for_height(height)
}

/// Return the activation height for a hard-fork version.
#[must_use]
pub fn fork_height_for_version(network: Network, version: u8) -> Option<u64> {
    schedule(network).height_for_version(version)
}
