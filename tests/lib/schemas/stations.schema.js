module.exports = {
  name: 'Station',
  namePlural: 'stations',
  endpoint: '/stations',

  createValidData: (suffix = '') => ({
    name: `Test Station ${suffix || Date.now()}_${process.pid}`
  }),

  updateData: () => ({
    name: `Updated Station ${Date.now()}`
  }),

  query: {
    sortableFields: ['id', 'name', 'created_at', 'updated_at'],
    filterableFields: ['id', 'name'],
    selectableFields: ['id', 'name', 'created_at', 'updated_at']
  }
};
