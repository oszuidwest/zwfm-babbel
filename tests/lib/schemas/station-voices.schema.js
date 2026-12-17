module.exports = {
  name: 'StationVoice',
  namePlural: 'stationVoices',
  endpoint: '/station-voices',

  // Tests supply both foreign keys through fixture setup. A station-voice has
  // no update.
  createValidData: () => ({}),

  query: {
    sortableFields: ['id', 'station_id', 'voice_id', 'created_at', 'updated_at'],
    filterableFields: ['id', 'station_id', 'voice_id'],
    selectableFields: ['id', 'station_id', 'voice_id', 'created_at', 'updated_at']
  }
};
