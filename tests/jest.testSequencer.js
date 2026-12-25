// Runs the suites in a fixed order; unlisted suites run last.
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
