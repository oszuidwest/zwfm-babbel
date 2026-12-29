module.exports = {
  name: 'Bulletin',
  namePlural: 'bulletins',
  endpoint: '/bulletins',

  // Bulletins are generated through a station endpoint.
  createValidData: null,

  updateData: null,

  query: {
    sortableFields: ['id', 'station_id', 'created_at'],
    selectableFields: ['id', 'station_id', 'created_at']
  },

  validation: null
};
