import os
import re
import bcrypt

# ---------------------------------------------------------------------------
# In-Memory Collection Fallback (Used when MongoDB is unreachable/not deployed)
# ---------------------------------------------------------------------------
class InMemoryCollection:
    def __init__(self, name):
        self.name = name
        self.docs = []

    def _matches_query(self, doc, query):
        if not query:
            return True
        for k, v in query.items():
            if isinstance(v, dict):
                if '$regex' in v:
                    pattern = v['$regex']
                    flags = re.IGNORECASE if 'i' in v.get('$options', '') else 0
                    val = str(doc.get(k, ''))
                    if not re.search(pattern, val, flags):
                        return False
            else:
                if doc.get(k) != v:
                    return False
        return True

    def find_one(self, query=None, sort=None):
        matching = [d for d in self.docs if self._matches_query(d, query)]
        if sort:
            for field, order in sort:
                matching.sort(key=lambda d: d.get(field, 0), reverse=(order == -1))
        return dict(matching[0]) if matching else None

    def find(self, query=None):
        class InMemoryCursor:
            def __init__(self, docs, filter_fn):
                self.docs = [dict(d) for d in docs if filter_fn(d, query)]
            
            def sort(self, key_or_list, direction=1):
                if isinstance(key_or_list, list):
                    key, direction = key_or_list[0]
                else:
                    key = key_or_list
                self.docs.sort(key=lambda d: d.get(key, ''), reverse=(direction == -1))
                return self

            def skip(self, n):
                self.docs = self.docs[n:]
                return self

            def limit(self, n):
                self.docs = self.docs[:n]
                return self

            def __iter__(self):
                return iter(self.docs)

        return InMemoryCursor(self.docs, self._matches_query)

    def count_documents(self, query=None):
        return len([d for d in self.docs if self._matches_query(d, query)])

    def insert_one(self, doc):
        d = dict(doc)
        if '_id' not in d:
            d['_id'] = str(len(self.docs) + 1)
        self.docs.append(d)

    def insert_many(self, docs):
        for doc in docs:
            self.insert_one(doc)

    def update_one(self, query, update):
        target = self.find_one(query)
        if target:
            for doc in self.docs:
                if doc.get('_id') == target.get('_id') or (query.get('username') and doc.get('username') == query.get('username')) or (query.get('id') and doc.get('id') == query.get('id')):
                    if '$set' in update:
                        doc.update(update['$set'])
                    return type('UpdateResult', (), {'matched_count': 1, 'modified_count': 1})()
        return type('UpdateResult', (), {'matched_count': 0, 'modified_count': 0})()

    def update_many(self, query, update):
        count = 0
        for doc in self.docs:
            if self._matches_query(doc, query):
                if '$set' in update:
                    doc.update(update['$set'])
                count += 1
        return type('UpdateResult', (), {'matched_count': count, 'modified_count': count})()

    def delete_one(self, query):
        for i, doc in enumerate(self.docs):
            if self._matches_query(doc, query):
                del self.docs[i]
                return type('DeleteResult', (), {'deleted_count': 1})()
        return type('DeleteResult', (), {'deleted_count': 0})()

    def delete_many(self, query):
        initial = len(self.docs)
        self.docs = [d for d in self.docs if not self._matches_query(d, query)]
        return type('DeleteResult', (), {'deleted_count': initial - len(self.docs)})()


class InMemoryDatabase(dict):
    def __getitem__(self, item):
        if item not in self:
            self[item] = InMemoryCollection(item)
        return super().__getitem__(item)


# ---------------------------------------------------------------------------
# MongoDB Configuration & Database Connection with Automatic Fallback
# ---------------------------------------------------------------------------
MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')

try:
    from pymongo import MongoClient
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=2000)
    client.admin.command('ping')
    db = client['api_monitoring']
    users_col = db['users']
    logs_col = db['requestlogs']
    alerts_col = db['alerts']
    mitigations_col = db['mitigations']
    recommendations_col = db['recommendations']
    crud_users_col = db['crud_users']
    print("Successfully connected to MongoDB database.")
except Exception as e:
    print(f"MongoDB unavailable ({e}). Using in-memory database fallback for Vercel/Local.")
    db = InMemoryDatabase()
    users_col = db['users']
    logs_col = db['requestlogs']
    alerts_col = db['alerts']
    mitigations_col = db['mitigations']
    recommendations_col = db['recommendations']
    crud_users_col = db['crud_users']


# ---------------------------------------------------------------------------
# Seed Database Helper Functions
# ---------------------------------------------------------------------------
def seed_database():
    """Seed default system administrators with passwords if not already present."""
    try:
        salt = bcrypt.gensalt(10)
        hashed_pass = bcrypt.hashpw(b"admin123", salt).decode('utf-8')
        
        # Admin Account 1 (Mapped to niveshns05@gmail.com)
        if users_col.count_documents({"username": "admin"}) == 0:
            users_col.insert_one({"username": "admin", "email": "niveshns05@gmail.com", "password": hashed_pass})
        else:
            users_col.update_one({"username": "admin"}, {"$set": {"email": "niveshns05@gmail.com"}})

        # Admin Account 2 (Mapped to admin@sentinel.ai)
        if users_col.count_documents({"username": "admin@sentinel.ai"}) == 0:
            users_col.insert_one({"username": "admin@sentinel.ai", "email": "admin@sentinel.ai", "password": hashed_pass})
        else:
            users_col.update_one({"username": "admin@sentinel.ai"}, {"$set": {"email": "admin@sentinel.ai"}})

        # Admin Account 3 (Alternative admin account, mapped to niveshns05@gmail.com)
        if users_col.count_documents({"username": "nive5h"}) == 0:
            users_col.insert_one({"username": "nive5h", "email": "niveshns05@gmail.com", "password": hashed_pass})
        else:
            users_col.update_one({"username": "nive5h"}, {"$set": {"email": "niveshns05@gmail.com"}})
            
        print("Admin users seeded/updated successfully.")
    except Exception as e:
        print("Database seed error:", e)


def seed_crud_users():
    """Seed starter mock student records for the CRUD API console demo."""
    try:
        if crud_users_col.count_documents({}) == 0:
            print("Seeding starter records for the Users API CRUD console...")
            crud_users_col.insert_many([
                {"id": 1, "name": "Nivesh", "role": "student"},
                {"id": 2, "name": "Rehan", "role": "student"},
                {"id": 3, "name": "Chandra", "role": "guide"},
            ])
            print("Users API CRUD demo collection seeded successfully.")
    except Exception as e:
        print("crud_users seed error:", e)

