package hosted

import (
	"context"
	"errors"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
)

// Documents is the little of a document store the issuer uses.
type Documents interface {
	create(ctx context.Context, collection, id string, v any) error
	// get answers ErrNotFound for a missing document.
	get(ctx context.Context, collection, id string, v any) error
	// createCapped creates the document unless limit documents already hold
	// value in field, in which case it answers errFull. Counting and creating
	// happen at once.
	createCapped(ctx context.Context, collection, field, value string, limit int, id string, v any) error
	// update reads the document into v, lets change amend it and writes it
	// back, all at once. An error from change writes nothing.
	update(ctx context.Context, collection, id string, v any, change func() error) error
	remove(ctx context.Context, collection, id string) error
	find(ctx context.Context, collection, field, value string, each func(decode func(any) error) error) error
}

type firestoreDocuments struct{ client *firestore.Client }

// NewDocuments keeps the issuer's records in the reports database.
func NewDocuments(client *firestore.Client) Documents { return firestoreDocuments{client} }

func (f firestoreDocuments) create(ctx context.Context, collection, id string, v any) error {
	_, err := f.client.Collection(collection).Doc(id).Create(ctx, v)
	return err
}

func (f firestoreDocuments) createCapped(ctx context.Context, collection, field, value string, limit int, id string, v any) error {
	// Every creator for one value writes the same lock document, which makes
	// their transactions run one after another.
	lock := f.client.Collection(collection + "_locks").Doc(secretHash(value))
	return f.client.RunTransaction(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		if _, err := tx.Get(lock); err != nil && !missing(err) {
			return err
		}
		held, err := tx.Documents(f.client.Collection(collection).Where(field, "==", value).Limit(limit)).GetAll()
		if err != nil {
			return err
		}
		if len(held) >= limit {
			return errFull
		}
		if err := tx.Create(f.client.Collection(collection).Doc(id), v); err != nil {
			return err
		}
		return tx.Set(lock, map[string]any{"last": id})
	})
}

func (f firestoreDocuments) get(ctx context.Context, collection, id string, v any) error {
	snap, err := f.client.Collection(collection).Doc(id).Get(ctx)
	if missing(err) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return snap.DataTo(v)
}

func (f firestoreDocuments) update(ctx context.Context, collection, id string, v any, change func() error) error {
	ref := f.client.Collection(collection).Doc(id)
	return f.client.RunTransaction(ctx, func(_ context.Context, tx *firestore.Transaction) error {
		snap, err := tx.Get(ref)
		if missing(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := snap.DataTo(v); err != nil {
			return err
		}
		if err := change(); err != nil {
			return err
		}
		return tx.Set(ref, v)
	})
}

func (f firestoreDocuments) remove(ctx context.Context, collection, id string) error {
	_, err := f.client.Collection(collection).Doc(id).Delete(ctx)
	return err
}

func (f firestoreDocuments) find(ctx context.Context, collection, field, value string, each func(decode func(any) error) error) error {
	query := f.client.Collection(collection).Where(field, "==", value).Limit(maxProjectTokens).Documents(ctx)
	defer query.Stop()
	for {
		snap, err := query.Next()
		if errors.Is(err, iterator.Done) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := each(snap.DataTo); err != nil {
			return err
		}
	}
}
