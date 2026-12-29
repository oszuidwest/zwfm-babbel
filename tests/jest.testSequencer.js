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
    const order = test => {
      const index = CustomSequencer.ORDER.findIndex(p => test.path.includes(p));
      return index === -1 ? CustomSequencer.ORDER.length : index;
    };

    return tests.sort((a, b) => order(a) - order(b));
  }
}

module.exports = CustomSequencer;
