module.exports = {
  name: 'Voice',
  namePlural: 'voices',
  endpoint: '/voices',

  createValidData: (suffix = '') => ({
    name: `Test Voice ${suffix || Date.now()}_${process.pid}`
  }),

  updateData: () => ({
    name: `Updated Voice ${Date.now()}`
  }),

  query: {
    sortableFields: ['id', 'name', 'created_at', 'updated_at'],
    selectableFields: ['id', 'name', 'created_at', 'updated_at']
  }
};
