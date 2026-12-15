module.exports = {
  name: 'Station',
  namePlural: 'stations',
  endpoint: '/stations',

  createValidData: (suffix = '') => ({
    name: `Test Station ${suffix || Date.now()}_${process.pid}`,
    pause_seconds: 2.0
  }),

  updateData: () => ({
    name: `Updated Station ${Date.now()}`,
    pause_seconds: 3.0
  }),

  query: {
    sortableFields: ['id', 'name', 'pause_seconds', 'created_at', 'updated_at'],
    filterableFields: ['id', 'name', 'pause_seconds'],
    selectableFields: ['id', 'name', 'pause_seconds', 'created_at', 'updated_at']
  }
};
