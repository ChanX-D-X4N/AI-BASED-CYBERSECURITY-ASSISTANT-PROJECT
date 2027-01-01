const { mongoose } = require('../lib/mongodb');

const alertSchema = new mongoose.Schema({
  title: { type: String, required: true },
  detail: { type: String, required: true },
}, { _id: false });

const scanSchema = new mongoose.Schema({
  type: { type: String, enum: ['Email', 'URL', 'PDF'], required: true, index: true },
  label: { type: String, required: true },
  score: { type: Number, min: 0, max: 100, required: true },
  verdict: { type: String, enum: ['Safe', 'Suspicious', 'High Risk'], required: true, index: true },
  detail: { type: String, default: '' },
  flags: { type: [alertSchema], default: [] },
  suggestions: { type: [String], default: [] },
}, { timestamps: true });

module.exports = mongoose.models.Scan || mongoose.model('Scan', scanSchema);
