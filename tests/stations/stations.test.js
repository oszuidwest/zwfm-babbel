const TestHelpers = require('../lib/TestHelpers');
const stationsSchema = require('../lib/schemas/stations.schema');
const { generateCrudTests, generateQueryTests, generateValidationTests } = require('../lib/generators');
const { createMySQLExecutor } = require('../lib/MySQLHelper');

describe('Stations', () => {
  // Every two sortable fields order some pair of fixtures oppositely, so a
  // field mapped to another field's column fails a sort test. name, the
  // default sort key, lists them as 1, 0, 3, 2; id rises with the fixture
  // index.
  const setupQueryTestData = async () => {
    const fixtures = [
      // [name, created_at, updated_at]
      ['B', 3, 4],
      ['A', 0, 6],
      ['D', 2, 7],
      ['C', 1, 5]
    ];
    const ids = [];
    const timestamps = [];
    for (const [index, [letter, createdAt, updatedAt]] of fixtures.entries()) {
      const station = await global.helpers.createStation(global.resources, `QuerySort${letter}_${index < 3 ? 'querykeep' : 'querydrop'}`);
      ids.push(station.id);
      timestamps.push([station.id, { created_at: createdAt, updated_at: updatedAt }]);
    }
    createMySQLExecutor().setTimestamps('stations', timestamps);
    return ids;
  };

  generateCrudTests(stationsSchema);
  generateQueryTests(stationsSchema, setupQueryTestData);
  generateValidationTests(stationsSchema);

  test('when a station is renamed to a name another station has, then a 409 duplicate names the name', async () => {
    const taken = await global.helpers.createStation(global.resources, 'TakenName');
    const other = await global.helpers.createStation(global.resources, 'OtherName');

    const clash = await global.api.apiCall('PUT', `/stations/${other.id}`, { name: taken.name });
    expect(clash.status).toBe(409);
    expect(clash.data.code).toBe('station.duplicate');
    expect(clash.data.detail).toContain(taken.name);

    // The write finds no row before it can collide, so a missing station is a 404.
    const missing = await global.api.apiCall('PUT', '/stations/999999999', { name: taken.name });
    expect(missing.status).toBe(404);
    expect(missing.data.code).toBe('station.not_found');
    expect(missing.data.detail).toBe('Station not found');
  });

  test('when a missing station is deleted, then the 404 names its id', async () => {
    const missing = await global.api.apiCall('DELETE', '/stations/999999999');
    expect(missing.status).toBe(404);
    expect(missing.data.code).toBe('station.not_found');
    expect(missing.data.detail).toBe('Station with id 999999999 not found');
  });

  test('when a station with an active alert is deleted, then its alert is resolved only once the delete succeeds', async () => {
    const alerts = async () => (await global.api.http({ url: `${global.api.apiBase}/health` })).data.alerts;
    const { id } = await global.helpers.createStation(global.resources, 'AlertedStation');
    const voice = await global.helpers.createVoice(global.resources, 'DependencyTestVoice');
    const stationVoice = await global.helpers.createStationVoice(global.resources, id, voice.id);
    const before = await alerts();

    // A station without stories gets no bulletin, which raises its shortage alert.
    await global.helpers.publicBulletinRequest(id, { key: TestHelpers.AUTOMATION_KEY, max_age: '0' });
    expect(await alerts()).toBe(before + 1);

    const blocked = await global.api.apiCall('DELETE', `/stations/${id}`);
    expect(blocked.status).toBe(409);
    expect(blocked.data.code).toBe('station.has_dependencies');
    expect(blocked.data.detail).toContain('bulletins or station_voices');
    expect(await alerts()).toBe(before + 1);

    expect((await global.api.apiCall('DELETE', `/station-voices/${stationVoice.id}`)).status).toBe(204);
    expect((await global.api.apiCall('DELETE', `/stations/${id}`)).status).toBe(204);
    expect(await alerts()).toBe(before);
  });
});
