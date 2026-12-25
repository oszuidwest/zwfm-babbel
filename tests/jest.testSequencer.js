// Shared database state requires dependency-ordered suites.
const Sequencer = require('@jest/test-sequencer').default;

class CustomSequencer extends Sequencer {
  static ORDER = [
    'auth/auth.test.js',
    'auth/permissions.test.js',
    'auth/lockout.test.js',
    'stations/stations.test.js',
    'voices/voices.test.js',
    'station-voices/station-voices.test.js',
    'stories/stories.test.js',
    'tts/tts.test.js',
    'settings/tts-settings.test.js',
    'bulletins/bulletins.test.js',
    'bulletins/bulletin-cleanup.test.js',
    'automation/automation.test.js',
    'users/users.test.js',
    'openapi/openapi-contract.test.js',
    'validation/validation.test.js'
  ];

  // Rough duration in CI. Other suites take about a second.
  static SECONDS = {
    'bulletins/bulletins.test.js': 20,
    'auth/lockout.test.js': 7,
    'stories/stories.test.js': 5,
    'openapi/openapi-contract.test.js': 5,
    'auth/permissions.test.js': 4,
    'settings/tts-settings.test.js': 4,
    'users/users.test.js': 4,
    'bulletins/bulletin-cleanup.test.js': 4,
    'automation/automation.test.js': 2
  };

  // Jest's own shards hold equal numbers of suites. These take about equally
  // long: the slowest suite goes first, each to the shard with the least work.
  shard(tests, { shardIndex, shardCount }) {
    const seconds = ({ path }) =>
      Object.entries(CustomSequencer.SECONDS).find(([suite]) => path.includes(suite))?.[1] ?? 1;
    const shards = Array.from({ length: shardCount }, () => ({ seconds: 0, tests: [] }));
    const slowestFirst = [...tests].sort((a, b) => seconds(b) - seconds(a) || (a.path < b.path ? -1 : 1));
    for (const test of slowestFirst) {
      const shard = shards.reduce((least, next) => (next.seconds < least.seconds ? next : least));
      shard.tests.push(test);
      shard.seconds += seconds(test);
    }
    return shards[shardIndex - 1].tests;
  }

  sort(tests) {
    return tests.sort((a, b) => {
      const aIndex = CustomSequencer.ORDER.findIndex(p => a.path.includes(p));
      const bIndex = CustomSequencer.ORDER.findIndex(p => b.path.includes(p));

      // Unknown tests go to the end
      const aOrder = aIndex === -1 ? 999 : aIndex;
      const bOrder = bIndex === -1 ? 999 : bIndex;

      return aOrder - bOrder;
    });
  }
}

module.exports = CustomSequencer;
