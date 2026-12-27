-- Public pricing page (frontend /pricing). Prices are INR minor units (paise), like every other amount here;
-- NULL = "Custom quotation". The site converts INR to the visitor's currency for display only.
CREATE TABLE pricing_plans (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  price INTEGER CHECK (price IS NULL OR price >= 0),
  includes TEXT NOT NULL DEFAULT '[]',  -- JSON array of deliverables
  cta TEXT,
  published INTEGER NOT NULL DEFAULT 1 CHECK (published IN (0, 1)),
  sort INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX pricing_public ON pricing_plans(published, sort);

INSERT INTO pricing_plans (name, description, price, includes, cta, sort) VALUES
  ('Websites',
   'Custom-designed websites built to communicate your brand, showcase your business and convert visitors into customers.',
   3500000,
   '["Custom website design","Responsive development","Essential SEO setup","Contact form integration","Deployment and launch","Basic performance optimisation"]',
   'Discuss your website', 0),
  ('Digital Products',
   'Custom web applications and digital platforms designed around your business operations and requirements.',
   10000000,
   '["Custom web application development","Admin dashboard development","Database integration","Authentication and user management","API integrations","Testing and deployment"]',
   'Discuss your application', 1),
  ('AI & SaaS Solutions',
   'Intelligent digital products and scalable software systems built around your business requirements.',
   NULL,
   '["SaaS product development","AI assistants and intelligent integrations","Custom backend architecture","Business-specific system integrations","Scalable infrastructure","Custom functionality and workflows"]',
   'Request a custom quote', 2);
